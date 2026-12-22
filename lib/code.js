'use strict';
/* 家族同步碼：產生 / 解析 / 檢查碼（Node 與測試共用；前端 index.html 內嵌相同演算法）。
   格式：XXXX-XXXX-XXXX-XXXX-XX（共 18 碼，不含連字號）
   結構：前 6 碼 roomId（找房間用）＋中間 10 碼 secret（證明身分用）＋末 2 碼檢查碼。
   字母表 31 個字元，避開易混淆的 0 / O / 1 / I / L。
   檢查碼：滾動雜湊 mod 31^2，單一字元打錯必被擋下（送出前就攔截，不浪費一次連線）。
   安全邊界：伺服器永遠不存明文碼；roomId 只以 sha256 形式當 Postgres room_key，
   secret 只以 sha256(salt + secret) 驗證值保存（見 api/ledger.js）。 */
const crypto = require('crypto');

const SYNC_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // 31 字元，無 0/O/1/I/L
const SYNC_CODE_ROOM_LEN = 6;
const SYNC_CODE_SECRET_LEN = 10;
const SYNC_CODE_CHECK_LEN = 2;
const SYNC_CODE_PAYLOAD_LEN = SYNC_CODE_ROOM_LEN + SYNC_CODE_SECRET_LEN; // 16
const SYNC_CODE_TOTAL_LEN = SYNC_CODE_PAYLOAD_LEN + SYNC_CODE_CHECK_LEN; // 18

function syncCodeCheckChars(payload) {
  const base = SYNC_CODE_ALPHABET.length; // 31
  let h = 0;
  for (let i = 0; i < payload.length; i++) {
    const idx = SYNC_CODE_ALPHABET.indexOf(payload[i]);
    if (idx < 0) return null;
    h = (h * 33 + idx + 1) % (base * base);
  }
  return SYNC_CODE_ALPHABET[Math.floor(h / base)] + SYNC_CODE_ALPHABET[h % base];
}

function formatSyncCode(raw) {
  const s = String(raw || '');
  if (s.length !== SYNC_CODE_TOTAL_LEN) return s;
  return s.slice(0, 4) + '-' + s.slice(4, 8) + '-' + s.slice(8, 12) + '-' +
    s.slice(12, 16) + '-' + s.slice(16, 18);
}

/* 貼上容忍：空白、換行、連字號有無、小寫。其他字元（尤其 0/O/1/I/L）直接判錯，
   不做猜測對應，避免把打錯的碼「修正」成別人的房間。 */
function normalizeSyncCodeInput(input) {
  return String(input == null ? '' : input).toUpperCase().replace(/[\s-]+/g, '');
}

function parseSyncCode(input) {
  const raw = normalizeSyncCodeInput(input);
  if (raw.length !== SYNC_CODE_TOTAL_LEN) return null;
  for (let i = 0; i < raw.length; i++) {
    if (SYNC_CODE_ALPHABET.indexOf(raw[i]) < 0) return null;
  }
  const payload = raw.slice(0, SYNC_CODE_PAYLOAD_LEN);
  const check = raw.slice(SYNC_CODE_PAYLOAD_LEN);
  if (syncCodeCheckChars(payload) !== check) return null;
  return {
    roomId: payload.slice(0, SYNC_CODE_ROOM_LEN),
    secret: payload.slice(SYNC_CODE_ROOM_LEN),
    payload,
    check,
    raw,
    formatted: formatSyncCode(raw),
  };
}

function isValidSyncCode(input) {
  return parseSyncCode(input) !== null;
}

/* randomIndex 可注入（測試用）；預設用 crypto.randomInt，31 個字元均勻分布、無偏差。 */
function generateSyncCode(randomIndex) {
  const pick = typeof randomIndex === 'function'
    ? randomIndex
    : function () { return crypto.randomInt(SYNC_CODE_ALPHABET.length); };
  let payload = '';
  for (let i = 0; i < SYNC_CODE_PAYLOAD_LEN; i++) {
    const n = pick(SYNC_CODE_ALPHABET.length);
    if (!Number.isInteger(n) || n < 0 || n >= SYNC_CODE_ALPHABET.length) {
      throw new Error('randomIndex out of range');
    }
    payload += SYNC_CODE_ALPHABET[n];
  }
  return formatSyncCode(payload + syncCodeCheckChars(payload));
}

/* 同一本帳三種角色碼：相同 roomId、不同 secret。管理人碼可換碼，
   團員碼可記帳，唯讀碼只能看。伺服器只存各角色 hash verifier。 */
function generateSyncCodeForRoom(roomId, randomIndex) {
  if (!roomId || roomId.length !== SYNC_CODE_ROOM_LEN) throw new Error('roomId length');
  for (let i=0;i<roomId.length;i++) if (SYNC_CODE_ALPHABET.indexOf(roomId[i])<0) throw new Error('roomId alphabet');
  const pick = typeof randomIndex === 'function' ? randomIndex : function(){return crypto.randomInt(SYNC_CODE_ALPHABET.length);};
  let secret='';
  while(secret.length<SYNC_CODE_SECRET_LEN){
    const n=pick(SYNC_CODE_ALPHABET.length);
    if(!Number.isInteger(n)||n<0||n>=SYNC_CODE_ALPHABET.length) throw new Error('randomIndex out of range');
    secret+=SYNC_CODE_ALPHABET[n];
  }
  const payload=roomId+secret;
  return formatSyncCode(payload+syncCodeCheckChars(payload));
}
function generateRoleCodes(randomIndex) {
  const admin=generateSyncCode(randomIndex);
  const roomId=parseSyncCode(admin).roomId;
  let member, readonly;
  do { member=generateSyncCodeForRoom(roomId, randomIndex); } while(member===admin);
  do { readonly=generateSyncCodeForRoom(roomId, randomIndex); } while(readonly===admin||readonly===member);
  return {admin, member, readonly};
}
function generateRoleCodesForRoom(roomId, randomIndex) {
  let admin,member,readonly;
  admin=generateSyncCodeForRoom(roomId,randomIndex);
  do{member=generateSyncCodeForRoom(roomId,randomIndex);}while(member===admin);
  do{readonly=generateSyncCodeForRoom(roomId,randomIndex);}while(readonly===admin||readonly===member);
  return {admin,member,readonly};
}

module.exports = {
  SYNC_CODE_ALPHABET,
  SYNC_CODE_ROOM_LEN,
  SYNC_CODE_SECRET_LEN,
  SYNC_CODE_CHECK_LEN,
  SYNC_CODE_PAYLOAD_LEN,
  SYNC_CODE_TOTAL_LEN,
  syncCodeCheckChars,
  formatSyncCode,
  normalizeSyncCodeInput,
  parseSyncCode,
  isValidSyncCode,
  generateSyncCode,
  generateSyncCodeForRoom,
  generateRoleCodes,
  generateRoleCodesForRoom,
};
