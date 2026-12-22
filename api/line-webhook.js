'use strict';
/* v8.4 LINE Messaging API webhook（背景準備，待 Cc 開頻道後啟用）。
   啟用需 Cc 本人：LINE Developers 建立 Messaging API channel、把
   LINE_CHANNEL_SECRET / LINE_CHANNEL_ACCESS_TOKEN 設進 Vercel 環境變數、
   webhook URL 填 https://family-ledger-six-black.vercel.app/api/line-webhook。
   未設定密鑰時回 503 configured:false，不假裝完成；密鑰不經手助理、不寫進程式碼。
   綁定只存 LINE id 的 HMAC 雜湊與 room_key，不存明文邀請碼/LINE id。 */
const crypto = require('crypto');
const { parseSyncCode } = require('../lib/code');
const bot = require('../lib/line-bot');

function sha256Hex(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function roomKey(roomId) { return 'ledger:v1:' + sha256Hex(roomId); /* 與api/ledger.js roomKey一致 */ }
function lineIdHash(secret, lineId) {
  return crypto.createHmac('sha256', secret).update('line:' + String(lineId)).digest('hex');
}
function verifyRole(record, secret) {
  if (!record || !record.roles) return null;
  for (const role of ['admin', 'member', 'readonly']) {
    const v = record.roles[role];
    if (!v) continue;
    try {
      if (v.algo === 'scrypt' || v.salt) {
        const hash = crypto.scryptSync(secret, v.salt, 32, { N: 16384, r: 8, p: 1 });
        if (crypto.timingSafeEqual(hash, Buffer.from(v.verifier, 'hex'))) return role;
      } else if (v.verifier && sha256Hex((v.salt || '') + secret) === v.verifier) return role;
    } catch (e) {}
  }
  return null;
}
async function getSql() {
  const cs = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
  if (!cs) return null;
  const { neon } = require('@neondatabase/serverless');
  return neon(cs);
}
async function ensureTables(sql) {
  await sql.query('CREATE TABLE IF NOT EXISTS family_ledger_line_bindings (line_hash text PRIMARY KEY, room_key text NOT NULL, role text NOT NULL, push_enabled boolean NOT NULL DEFAULT true, updated_at timestamptz NOT NULL DEFAULT now())', []);
  await sql.query('CREATE TABLE IF NOT EXISTS family_ledger_line_push_quota (day text PRIMARY KEY, count bigint NOT NULL DEFAULT 0)', []);
}
async function reply(token, accessToken, text) {
  await fetch('https://api.line.me/v2/bot/message/reply', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + accessToken },
    body: JSON.stringify({ replyToken: token, messages: [{ type: 'text', text: String(text).slice(0, 4900) }] }),
  });
}
async function handleEvent(ev, ctx) {
  const { sql, secret, accessToken } = ctx;
  const lineId = ev.source && (ev.source.userId || ev.source.groupId || ev.source.roomId);
  if (!lineId || !ev.replyToken) return;
  const hash = lineIdHash(secret, lineId);
  if (ev.type === 'follow' || ev.type === 'join') {
    await reply(ev.replyToken, accessToken, '歡迎使用旅遊分帳機器人。\n' + bot.HELP_TEXT);
    return;
  }
  if (ev.type !== 'message' || !ev.message || ev.message.type !== 'text') return;
  const parsed = bot.parseCommand(ev.message.text);
  if (parsed.cmd === 'help' || parsed.cmd === 'unknown') {
    await reply(ev.replyToken, accessToken, bot.HELP_TEXT);
    return;
  }
  if (parsed.cmd === 'bind') {
    const codeText = String(parsed.code || '').replace(/.*#invite=/, '').trim();
    const code = parseSyncCode(codeText.split(/\s/)[0]);
    if (!code) { await reply(ev.replyToken, accessToken, '邀請碼格式不正確，請貼管理人傳的團員邀請碼（例如 XXXX-XXXX-XXXX-XXXX-XX）。'); return; }
    const rows = await sql.query('SELECT record FROM family_ledger_rooms WHERE room_key=$1', [roomKey(code.roomId)]);
    const record = rows.length ? (typeof rows[0].record === 'string' ? JSON.parse(rows[0].record) : rows[0].record) : null;
    const role = record ? verifyRole(record, code.secret) : null;
    if (!role) { await reply(ev.replyToken, accessToken, '邀請碼錯誤，無法綁定這本帳。請確認是管理人傳的最新邀請碼。'); return; }
    await sql.query(
      'INSERT INTO family_ledger_line_bindings(line_hash,room_key,role,push_enabled,updated_at) VALUES($1,$2,$3,true,now()) ON CONFLICT(line_hash) DO UPDATE SET room_key=$2,role=$3,updated_at=now()',
      [hash, roomKey(code.roomId), role]);
    await reply(ev.replyToken, accessToken, '綁定成功（' + (role === 'admin' ? '管理人' : role === 'member' ? '團員' : '唯讀') + '）。傳「結算」可查總支出與每人淨額。');
    return;
  }
  if (parsed.cmd === 'unbind') {
    await sql.query('DELETE FROM family_ledger_line_bindings WHERE line_hash=$1', [hash]);
    await reply(ev.replyToken, accessToken, '已解除綁定。');
    return;
  }
  if (parsed.cmd === 'pushOn' || parsed.cmd === 'pushOff') {
    const rows = await sql.query('UPDATE family_ledger_line_bindings SET push_enabled=$2,updated_at=now() WHERE line_hash=$1 RETURNING line_hash',
      [hash, parsed.cmd === 'pushOn']);
    await reply(ev.replyToken, accessToken, rows.length
      ? (parsed.cmd === 'pushOn' ? '推播已開：只推結算/公款不足等重要事件，每日上限不洗版。' : '推播已關。')
      : '尚未綁定，請先傳「綁定 <邀請碼>」。');
    return;
  }
  if (parsed.cmd === 'settlement') {
    const binds = await sql.query('SELECT room_key FROM family_ledger_line_bindings WHERE line_hash=$1', [hash]);
    if (!binds.length) { await reply(ev.replyToken, accessToken, '尚未綁定，請先傳「綁定 <邀請碼>」。'); return; }
    const rows = await sql.query('SELECT record FROM family_ledger_rooms WHERE room_key=$1', [binds[0].room_key]);
    const record = rows.length ? (typeof rows[0].record === 'string' ? JSON.parse(rows[0].record) : rows[0].record) : null;
    await reply(ev.replyToken, accessToken, bot.summaryText(bot.computeSummary(record && record.state)));
  }
}
async function handler(req, res) {
  function send(status, payload) {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(payload));
  }
  const secret = process.env.LINE_CHANNEL_SECRET || '';
  const accessToken = process.env.LINE_CHANNEL_ACCESS_TOKEN || '';
  if (!secret || !accessToken) {
    send(503, { ok: false, configured: false, error: 'LINE 機器人尚未設定：需 Cc 本人在 LINE Developers 建立 Messaging API channel 並設定密鑰環境變數' });
    return;
  }
  if (!req || req.method !== 'POST') { res.setHeader('Allow', 'POST'); send(405, { error: '只接受 POST' }); return; }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks);
  if (!bot.verifyLineSignature(secret, raw, req.headers['x-line-signature'])) {
    send(401, { error: '簽章驗證失敗' });
    return;
  }
  let body;
  try { body = JSON.parse(raw.toString('utf8')); } catch (e) { send(400, { error: 'JSON 格式錯誤' }); return; }
  const sql = await getSql();
  if (!sql) { send(503, { ok: false, configured: false, error: '資料庫尚未設定' }); return; }
  await ensureTables(sql);
  for (const ev of (body.events || [])) {
    try { await handleEvent(ev, { sql, secret, accessToken }); } catch (e) { /* 單一事件失敗不擋其他事件 */ }
  }
  send(200, { ok: true });
}
module.exports = handler;
module.exports.verifyRole = verifyRole;
module.exports.lineIdHash = lineIdHash;
