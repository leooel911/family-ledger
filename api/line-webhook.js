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
function verifyRole(record, secret) { /* v8.5 固定三次驗證不洩漏存在/角色,algo判斷修正 */
  let found = null;
  for (const role of ['admin', 'member', 'readonly']) {
    const v = record && record.roles ? record.roles[role] : null;
    try {
      if (v && v.algo === 'scrypt' && v.salt && v.verifier) {
        const hash = crypto.scryptSync(secret, v.salt, 32, { N: 16384, r: 8, p: 1 });
        if (crypto.timingSafeEqual(hash, Buffer.from(v.verifier, 'hex'))) found = role;
      } else if (v && v.verifier && !v.algo) {
        if (sha256Hex((v.salt || '') + secret) === v.verifier) found = role;
        crypto.scryptSync(secret, 'dummy-salt-v85', 32, { N: 16384, r: 8, p: 1 });
      } else {
        crypto.scryptSync(secret, 'dummy-salt-v85', 32, { N: 16384, r: 8, p: 1 });
      }
    } catch (e) {}
  }
  return found;
}
async function getSql() {
  const cs = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
  if (!cs) return null;
  const { neon } = require('@neondatabase/serverless');
  return neon(cs);
}
let __tablesReady = null;
async function ensureTables(sql) { /* v8.5 快取,不每次DDL;push預設關 */
  if (!__tablesReady) __tablesReady = (async function(){
    await sql.query('CREATE TABLE IF NOT EXISTS family_ledger_line_bindings (line_hash text PRIMARY KEY, room_key text NOT NULL, role text NOT NULL, push_enabled boolean NOT NULL DEFAULT false, updated_at timestamptz NOT NULL DEFAULT now())', []);
    await sql.query('CREATE TABLE IF NOT EXISTS family_ledger_line_push_quota (day text PRIMARY KEY, count bigint NOT NULL DEFAULT 0)', []);
    await sql.query('ALTER TABLE family_ledger_line_bindings ADD COLUMN IF NOT EXISTS role_fp text', []); /* v8.7 綁定指紋,換碼撤銷 */
  })().catch(function(e){ __tablesReady = null; throw e; });
  return __tablesReady;
}
async function reply(token, accessToken, text) {
  const ctrl = new AbortController(); const timer = setTimeout(function(){ctrl.abort();}, 5000); /* v8.5 逾時 */
  try { await fetch('https://api.line.me/v2/bot/message/reply', { signal: ctrl.signal,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + accessToken },
    body: JSON.stringify({ replyToken: token, messages: [{ type: 'text', text: String(text).slice(0, 4900) }] }),
  }); } finally { clearTimeout(timer); }
}
async function handleEvent(ev, ctx) {
  const { sql, secret, accessToken } = ctx;
  const lineId = ev.source && ev.source.userId;
  const isPrivate = !!(ev.source && ev.source.type === 'user' && lineId); /* v8.7 LINE私訊限制:群組/聊天室即使帶userId也不綁定不查帳 */
  if (ev.type === 'unfollow') { if (lineId) await sql.query('DELETE FROM family_ledger_line_bindings WHERE line_hash=$1', [lineIdHash(secret, lineId)]); return; } /* v8.7 封鎖無replyToken也要解綁 */
  if (!isPrivate) { if (ev.replyToken && (ev.type === 'message' || ev.type === 'join')) await reply(ev.replyToken, accessToken, '請私訊機器人綁定與查結算，群組裡不顯示帳本。'); return; }
  if (!ev.replyToken) return;
  const hash = lineIdHash(secret, lineId);
  if (ev.type === 'follow' || ev.type === 'join') {
    await reply(ev.replyToken, accessToken, '歡迎使用旅遊分帳機器人。\n' + bot.HELP_TEXT);
    return;
  }
  if (ev.type !== 'message' || !ev.message || ev.message.type !== 'text') return;
  const __rawText = String((ev.message && ev.message.text) || '');
  const __normText = __rawText.replace(/[\uFF01-\uFF5E]/g, function(c){return String.fromCharCode(c.charCodeAt(0)-0xFEE0);}).replace(/\u3000/g,' ').replace(/[\u200B-\u200D\uFEFF\u00AD\u2060]/g,'').replace(/[\u2010-\u2015\u2212]/g,'-')
    .replace(/(#join=)\s+/gi,'$1').replace(/\s+(&role=)/gi,'$1')
    .replace(/[A-Z2-9]{4}(?:[\s-]+[A-Z2-9]{4}){3}[\s-]+[A-Z2-9]{2}/gi,function(m){return m.toUpperCase().replace(/[\s-]+/g,'-');}); /* v9.2 全形/零寬/異體連字號/換行斷碼與前端貼上一致,多組碼仍擋 */
  const __cmdText = __normText.trim().replace(/[。．.!！?？]+$/g, '').replace(/^綁定\s*[:：]?\s*/, '綁定 ').replace(/^推播\s*(開|關)$/, '推播$1').replace(/^解除\s*綁定$/, '解除綁定'); /* v9.0 綁定：/綁定無空格/推播 開/解除 綁定都懂 */
  let parsed = bot.parseCommand(__cmdText);
  const __rawCodes = __normText.toUpperCase().match(/[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{2}/g) || [];
  if (new Set(__rawCodes).size > 1) { await reply(ev.replyToken, accessToken, '訊息裡有多組邀請碼，請只傳最新一組邀請連結或邀請碼。'); return; } /* v8.9 兩條連結一起貼不默默選第一組 */
  const __linkCode = __normText.match(/#join=([^\s&<>()\[\]{}「」『』，。、；：！？,.!?;:'"`]+)/); /* v8.8 直接貼邀請連結(#join=)也能綁定,不被help早退擋下 */
  if (parsed.cmd !== 'bind' && __linkCode) parsed = { cmd: 'bind', code: __linkCode[1] };
  if (parsed.cmd === 'help' || parsed.cmd === 'unknown') {
    await reply(ev.replyToken, accessToken, bot.HELP_TEXT);
    return;
  }
  if (parsed.cmd === 'bind') {
    let codeText = String(parsed.code || '');
    const __jm = codeText.match(/#(?:join|invite)=([^\s&<>()\[\]{}「」『』，。、；：！？,.!?;:'"`]+)/);
    if (__jm) codeText = __jm[1];
    try { codeText = decodeURIComponent(codeText); } catch (e) {}
    codeText = codeText.replace(/[<>()\[\]{}「」『』，。、；：！？,.!?;:'"`]+$/g, '').trim();
    const __allCodes = codeText.toUpperCase().match(/[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{2}/g) || [];
    if (new Set(__allCodes).size > 1) { await reply(ev.replyToken, accessToken, '訊息裡有多組邀請碼，請只傳最新一組邀請連結或邀請碼。'); return; } /* v8.8 多組不默默選第一組 */
    const code = parseSyncCode((__allCodes[0] || codeText.split(/\s/)[0] || ''));
    if (!code) { await reply(ev.replyToken, accessToken, '邀請碼格式不正確，請貼管理人傳的團員邀請碼（例如 XXXX-XXXX-XXXX-XXXX-XX）。'); return; }
    const rows = await sql.query('SELECT record FROM family_ledger_rooms WHERE room_key=$1', [roomKey(code.roomId)]);
    const record = rows.length ? (typeof rows[0].record === 'string' ? JSON.parse(rows[0].record) : rows[0].record) : null;
    const role = record ? verifyRole(record, code.secret) : null;
    if (!role) { await reply(ev.replyToken, accessToken, '邀請碼錯誤，無法綁定這本帳。請確認是管理人傳的最新邀請碼。'); return; }
    const rv = record.roles && record.roles[role];
    const roleFp = sha256Hex(role + ':' + ((rv && rv.salt) || '') + ':' + ((rv && rv.verifier) || record.verifier || ''));
    await sql.query(
      'INSERT INTO family_ledger_line_bindings(line_hash,room_key,role,role_fp,push_enabled,updated_at) VALUES($1,$2,$3,$4,false,now()) ON CONFLICT(line_hash) DO UPDATE SET room_key=$2,role=$3,role_fp=$4,push_enabled=false,updated_at=now()',
      [hash, roomKey(code.roomId), role, roleFp]); /* v8.7 重新綁定推播預設關,不沿用舊團開關 */
    await reply(ev.replyToken, accessToken, '綁定成功（' + (role === 'admin' ? '管理人' : role === 'member' ? '團員' : '唯讀') + '）。傳「結算」可查總支出與每人淨額。');
    return;
  }
  if (parsed.cmd === 'unbind') {
    const del = await sql.query('DELETE FROM family_ledger_line_bindings WHERE line_hash=$1 RETURNING line_hash', [hash]);
    await reply(ev.replyToken, accessToken, del.length ? '已解除綁定，推播偏好一併清除。' : '目前沒有綁定，不用解除。');
    return;
  }
  if (parsed.cmd === 'pushOn' || parsed.cmd === 'pushOff' || parsed.cmd === 'settlement') {
    const binds0 = await sql.query('SELECT room_key,role,role_fp FROM family_ledger_line_bindings WHERE line_hash=$1', [hash]);
    if (binds0.length) { /* v8.7 綁定撤銷:換碼後指紋不符/舊綁定無指紋,自動解綁要求重新綁定 */
      const rr = await sql.query('SELECT record FROM family_ledger_rooms WHERE room_key=$1', [binds0[0].room_key]);
      const rec0 = rr.length ? (typeof rr[0].record === 'string' ? JSON.parse(rr[0].record) : rr[0].record) : null;
      const rv0 = rec0 && rec0.roles && rec0.roles[binds0[0].role];
      const fp0 = rec0 ? sha256Hex(binds0[0].role + ':' + ((rv0 && rv0.salt) || '') + ':' + ((rv0 && rv0.verifier) || rec0.verifier || '')) : '';
      if (!rec0 || !binds0[0].role_fp || binds0[0].role_fp !== fp0) {
        await sql.query('DELETE FROM family_ledger_line_bindings WHERE line_hash=$1', [hash]);
        await reply(ev.replyToken, accessToken, '綁定已撤銷（邀請碼可能已換新）。請用管理人傳的最新邀請碼重新綁定。');
        return;
      }
    }
  }
  if (parsed.cmd === 'pushOn' || parsed.cmd === 'pushOff') {
    const rows = await sql.query('UPDATE family_ledger_line_bindings SET push_enabled=$2,updated_at=now() WHERE line_hash=$1 RETURNING line_hash',
      [hash, parsed.cmd === 'pushOn']);
    await reply(ev.replyToken, accessToken, rows.length
      ? (parsed.cmd === 'pushOn' ? '已記錄推播偏好：機器人主動推播尚未啟用，啟用後只推重要事件，每日上限不洗版。目前不會收到主動推播。' : '推播偏好已關。') /* v8.7 推播開關誠實,不假裝已推 */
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
  const chunks = []; let total = 0;
  for await (const c of req) { total += c.length; if (total > 262144) { send(413, { error: '請求太大' }); return; } chunks.push(c); } /* v8.5 256KB上限驗簽前擋 */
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
  for (const ev of (Array.isArray(body.events) ? body.events.slice(0, 20) : [])) { /* v8.5 events上限20 */
    try { await handleEvent(ev, { sql, secret, accessToken }); } catch (e) { /* 單一事件失敗不擋其他事件 */ }
  }
  send(200, { ok: true });
}
module.exports = handler;
module.exports.verifyRole = verifyRole;
module.exports.lineIdHash = lineIdHash;
module.exports.handleEvent = handleEvent; /* v8.7 測試 */
