'use strict';
/* v8.4 LINE 機器人純邏輯（可測試）：簽章驗證、指令解析、結算摘要、推播額度。
   免費額度控制：回覆訊息（reply）不計推播額度，查詢一律用 reply；
   主動推播（push）輕用量方案約 200 則/月，預設每日上限 6 則、只推重要事件
   （結算完成/公款不足/每日摘要），新增消費不逐筆推，避免洗版與額度爆掉。 */
const crypto = require('crypto');

function verifyLineSignature(channelSecret, rawBody, signature) {
  if (!channelSecret || !signature) return false;
  const expected = crypto.createHmac('sha256', channelSecret).update(rawBody).digest('base64');
  const a = Buffer.from(expected), b = Buffer.from(String(signature));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function parseCommand(text) {
  const t = String(text || '').trim();
  if (!t) return { cmd: 'help' };
  if (/^(說明|help|幫助|指令)$/i.test(t)) return { cmd: 'help' };
  if (/^(結算|查結算|餘額|公款)$/.test(t)) return { cmd: 'settlement' };
  if (/^解除綁定$/.test(t)) return { cmd: 'unbind' };
  if (/^推播開$/.test(t)) return { cmd: 'pushOn' };
  if (/^推播關$/.test(t)) return { cmd: 'pushOff' };
  const m = t.match(/^綁定\s+(.+)$/);
  if (m) return { cmd: 'bind', code: m[1].trim() };
  /* 直接貼邀請連結/邀請碼也當綁定 */
  if (/[A-Z0-9-]{18,}/i.test(t.replace(/\s/g, '')) && /(invite|綁定|#)/i.test(t) === false && t.replace(/[\s-]/g, '').length <= 24) {
    return { cmd: 'bind', code: t };
  }
  return { cmd: 'unknown' };
}
const HELP_TEXT = [
  '旅遊分帳機器人指令：',
  '・綁定 <邀請碼>：綁定這一團帳本（管理人傳的團員邀請碼）',
  '・結算：查目前行程總支出、公款餘額與每人淨額',
  '・推播開／推播關：重要事件通知（結算/公款不足，每日上限不洗版）',
  '・解除綁定：取消這支 LINE 與帳本的綁定',
  '記帳請開旅遊分帳：https://liff.line.me/2013115627-Fesi7ern',
].join('\n');

/* 結算摘要：個人已付+儲值 - 應分攤（含公款分攤）= 淨額；正=應收回，負=應補出。
   與前端兩本帳口徑一致：公款消費按分攤成員計應付，儲值計已付。 */
function computeSummary(state) {
  const trips = (state && state.trips) || [];
  const trip = trips.find(t => t.id === state.activeTripId) || trips[0];
  if (!trip) return null;
  const members = (trip.members || []).concat(trip.deletedMembers || []);
  const name = id => { const m = members.find(x => x.id === id); return m ? m.name : id; };
  const paid = {}, owed = {};
  members.forEach(m => { paid[m.id] = 0; owed[m.id] = 0; });
  let total = 0, poolSpent = 0, poolTopup = 0;
  (trip.topups || []).forEach(x => { poolTopup += Number(x.amount) || 0; }); /* 儲值不計個人淨額,公款餘額另列(兩本帳) */
  (trip.expenses || []).forEach(e => {
    const amt = Number(e.amount) || 0; total += amt;
    if (e.payer === 'pool') { poolSpent += amt; return; } /* 公款消費不計個人應付,公款餘額另列 */
    else if (paid[e.payer] != null) paid[e.payer] += amt;
    let parts = (e.participants && e.participants.length) ? e.participants : (trip.members || []).map(m => m.id);
    if (e.split === 'self' && e.payer !== 'pool') parts = [e.payer];
    if (e.split === 'custom' && e.custom && e.custom.values) {
      const vals = e.custom.values;
      if (e.custom.type === 'amount') {
        Object.keys(vals).forEach(id => { if (owed[id] != null) owed[id] += Number(vals[id]) || 0; });
        return;
      }
      const sum = Object.values(vals).reduce((a, b) => a + (Number(b) || 0), 0) || 1;
      Object.keys(vals).forEach(id => { if (owed[id] != null) owed[id] += amt * (Number(vals[id]) || 0) / sum; });
      return;
    }
    const share = parts.length ? amt / parts.length : 0;
    parts.forEach(id => { if (owed[id] != null) owed[id] += share; });
  });
  const lines = members.map(m => {
    const net = Math.round(((paid[m.id] || 0) - (owed[m.id] || 0)) * 100) / 100;
    return { id: m.id, name: name(m.id), net };
  });
  return {
    tripName: trip.name || '目前行程', total: Math.round(total * 100) / 100,
    poolBalance: Math.round((poolTopup - poolSpent) * 100) / 100, lines,
  };
}
function summaryText(summary) {
  if (!summary) return '尚未綁定帳本或帳本沒有行程。請先傳「綁定 <邀請碼>」。';
  const rows = summary.lines.map(l =>
    l.name + '：' + (l.net > 0.009 ? '應收回 ' + l.net : l.net < -0.009 ? '應補出 ' + (-l.net) : '已打平'));
  return ['【' + summary.tripName + '】總支出 ' + summary.total + '，公款餘額 ' + summary.poolBalance]
    .concat(rows)
    .concat(['詳細轉帳請開旅遊分帳結算頁：https://liff.line.me/2013115627-Fesi7ern'])
    .join('\n');
}
/* 推播額度：每日上限（預設6）保護免費200則/月；重要事件才推 */
function pushAllowed(countToday, cap) {
  const c = Number(cap) > 0 ? Number(cap) : 6;
  return (Number(countToday) || 0) < c;
}
module.exports = { verifyLineSignature, parseCommand, HELP_TEXT, computeSummary, summaryText, pushAllowed };
