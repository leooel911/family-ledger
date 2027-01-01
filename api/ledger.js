'use strict';
/* 家族同步後台：Vercel Node Function，儲存走 Neon Postgres（@neondatabase/serverless HTTP 查詢）。
   API：一律 POST /api/ledger，JSON body { action:'create'|'pull'|'push'|'rotate', code, codes?, newCodes?, state?, baseVersion? }
   權限：管理人碼可寫/邀請/換碼，團員碼可記帳，唯讀碼只能 pull、push 回 403。
   同步碼只放 body，絕不放 URL（避免進 log / 瀏覽紀錄）。
   伺服器不存明文碼：
     Postgres room_key = ledger:v1:<sha256(roomId)>，帳本紀錄存 JSONB，
     紀錄含三角色 salt 與 verifier = sha256(salt + secret)，比對用 timingSafeEqual。
   併發：version 欄位 + JSONB 紀錄；push 用 SQL CAS（UPDATE ... WHERE version = 期望值，
   衝突重讀重合併，最多 3 次，仍衝突回 409 讓客戶端重試）。
   錯誤一律 JSON { error:'...' }；不回 stack、不 log 碼 / state。
   環境變數（只寫名稱，值由 Vercel Marketplace 連接 Neon 時自動注入）：
     DATABASE_URL（備援 POSTGRES_URL；DATABASE_URL_UNPOOLED 只供 migration，本程式不用） */
const crypto = require('crypto');
const { parseSyncCode } = require('../lib/code');
const { mergeLedger, normalizeState, repairStateForSync } = require('../lib/merge'); /* v8.3 P0 自動瘦身修復 */

const MAX_BODY_BYTES = 4000000; // 長期使用：多趟行程累積，4MB 內（Vercel 上限約 4.5MB）
const MAX_TRIPS = 100;
const MAX_RECORDS = 20000; // 全部行程的消費 + 儲值總數上限
const MAX_MEMBERS_PER_TRIP = 200;
const MAX_DELETED_IDS = 20000;
const RATE_LIMIT_MAX = 120; // 每分鐘、每 IP + room
const GLOBAL_RATE_LIMIT_MAX = 600; // v6.7 每分鐘每 IP 總量，換 roomId 不能繞限流
const MAX_MERGED_BYTES = 3800000; // v6.7 合併後總量上限，防累積灌爆同步卡死
const MAX_SETTLEMENT_MARKS = 20000;
const CREATE_RATE_LIMIT_MAX = 5; /* v6.9 免費額度保護 */ // v6.3 每分鐘每 IP 建立房間上限，防換 roomId 灌爆免費額度
const GLOBAL_CREATE_RATE_LIMIT_MAX = 30; /* v7.2b 全域每分鐘建房上限：分散 IP 也不能灌爆免費額度 */
const GLOBAL_CREATE_DAILY_LIMIT_MAX = 1000; /* v7.2b 全域每日建房上限（固定窗） */
/* v8.1 建房總量預算：只算「間數」擋不住每間塞滿 3.8MB（1000 間/日 × 3.8MB 遠超
   Neon 免費 1GB 儲存）。改同時算位元組：全域每日新建帳本總量 64MiB、單一 IP
   每日 8MiB／50 間。家人正常建房只有幾 KB～幾百 KB，額度遠高於正常使用；
   分散 IP 灌房先撞全域位元組預算，單一 IP 先撞自己的預算、燒不掉全域。
   依據：OWASP API4 Unrestricted Resource Consumption（額度要涵蓋儲存量，
   不只請求數）；Neon 免費方案 1GB 儲存／5GB egress（README-後台設定）。 */
const GLOBAL_CREATE_DAILY_BYTES_MAX = 64 * 1024 * 1024;
const CREATE_DAILY_BYTES_PER_IP_MAX = 8 * 1024 * 1024;
const CREATE_DAILY_PER_IP_MAX = 50;
/* v8.2 計數器封頂：限流/預算計數累加到封頂就停，不再往上加。封頂遠高於所有
   額度（最大全域每日位元組 64MiB），到頂必然已超限回 429，行為不變；同時
   小於 int32 上限 2147483647，既有 integer 欄位遷移 bigint 完成前也不溢位。
   依據：OWASP API4 額度計數本身也要有界，計數溢位會讓限流失效或整批 502。 */
const RATE_COUNTER_CAP = 2000000000;
const MAX_ID_LENGTH = 500; /* v7.2b 所有 id 上限統一（與既有已付款標記上限一致，舊紀錄不因變嚴被磚化） */
const TOMBSTONE_WARN_RATIO = 0.8;
const MAX_RECORD_BYTES = 12 * 1024 * 1024; /* v7.3 record 總量上限，快照不無限放大 OWASP API4 */
function fitRecordBytes(next) { /* v7.4 裁中間代，保留最新/swap/最早受保護快照 */
  while (next.prevList && next.prevList.length > 1 && Buffer.byteLength(JSON.stringify(next), 'utf8') > MAX_RECORD_BYTES) {
    let idx = -1;
    for (let i = next.prevList.length - 1; i >= 1; i--) { if (next.prevList[i].reason !== 'restore-swap') { idx = i; break; } }
    if (idx < 0) idx = next.prevList.length - 1;
    next.prevList.splice(idx, 1); next.prev = next.prevList[0] || null;
  } return next; } /* v7.2b 墓碑達上限 80% 先警示，不等滿了才同步失敗 */
const RATE_LIMIT_WINDOW_SEC = 60;
const CAS_MAX_ATTEMPTS = 3;
const MEMBER_PUSH_MAX_NEW_RECORDS = 100; /* v7.1 團員單次新增配額，管理人不受限 */
const MEMBER_PUSH_MAX_GROWTH_BYTES = 256 * 1024;
const MEMBER_CUMULATIVE_WINDOW_MS = 24 * 60 * 60 * 1000; /* v7.5 團員累計配額窗 */
const MEMBER_CUMULATIVE_MAX_NEW_RECORDS = 500; /* v7.5 每房團員 24h 累計新增上限，防分批灌爆 OWASP API4 */
const MEMBER_CUMULATIVE_MAX_GROWTH_BYTES = 1024 * 1024;
const IDEMPOTENCY_KEEP = 20; /* v7.5 至少保留24h內最近20筆 Stripe慣例 */ /* v7.5 restore/rotate 冪等紀錄保留筆數 */
function parseIdempotencyKey(v) {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(v)) return false;
  return v;
}
function idempotencyEntry(record, action, key, fingerprint) {
  if (!key || !record || !Array.isArray(record.idempotency)) return null;
  const kh = sha256Hex(key);
  return record.idempotency.find(function (e) { return e && e.action === action && e.keyHash === kh && e.fingerprint === fingerprint; }) || null;
}
function idempotencyKeyEntry(record, action, key) {
  if (!key || !record || !Array.isArray(record.idempotency)) return null;
  const kh = sha256Hex(key);
  return record.idempotency.find(function (e) { return e && e.action === action && e.keyHash === kh; }) || null;
}
function withIdempotency(record, action, key, fingerprint, version) {
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  const list = (Array.isArray(record.idempotency) ? record.idempotency : []).filter(function (e) { return e && Number(e.at) >= cutoff && !(e.action === action && e.keyHash === sha256Hex(key)); });
  list.unshift({ action, keyHash: sha256Hex(key), fingerprint, version, at: Date.now() });
  return list.slice(0, IDEMPOTENCY_KEEP);
}
const SNAPSHOT_KEEP_RECENT = 3;
const SNAPSHOT_PROTECT_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
/* v7.1 快照時間制保留：最近 3 代＋7 天內最早一代不被分批破壞擠掉。
   舊格式條目可能缺 at：首次整理時補上現在時間（相容舊格式，保護期自整理起算）。 */
function normalizePrevEntry(entry, now) {
  if (!entry || typeof entry !== 'object' || !entry.state) return null;
  const at = Number(entry.at) > 0 ? Number(entry.at) : now;
  return Object.assign({}, entry, { at });
}
function slimSnapshotState(state) { /* v8.7 瘦身快照:剝巢狀刪除還原快照,回復帳本不需它,防快照放大 */
  if (!state || typeof state !== 'object') return state;
  const c = JSON.parse(JSON.stringify(state));
  if (Array.isArray(c.deletedIds)) c.deletedIds.forEach(function(d){ if (d) delete d.snapshot; });
  return c;
}
function retainPrevList(entries, now) {
  const ts = Number(now) > 0 ? Number(now) : Date.now();
  const seenSnap = new Set();
  const list = (Array.isArray(entries) ? entries : []).map(function (e) { return normalizePrevEntry(e, ts); }).filter(Boolean)
    .map(function(e){ return Object.assign({}, e, { state: slimSnapshotState(e.state) }); })
    .filter(function(e){ const h = sha256Hex(JSON.stringify(e.state)); if (seenSnap.has(h) && e.reason !== 'restore-swap') return false; seenSnap.add(h); return true; }); /* v8.7 快照去重 */
  const kept = list.slice(0, SNAPSHOT_KEEP_RECENT);
  let earliest = null;
  list.forEach(function (e) {
    if (ts - e.at <= SNAPSHOT_PROTECT_WINDOW_MS && (!earliest || e.at < earliest.at)) earliest = e;
  });
  if (earliest && kept.indexOf(earliest) === -1) kept.push(earliest);
  /* v7.2b restore swap 強制保留：滿載時目前版不被擠掉，逐代回復走完仍換得回來。
     只強制保留最新一筆 swap，數量有界，不無限累積。 */
  let swap = null;
  list.forEach(function (e) {
    if (e.reason === 'restore-swap' && (!swap || e.at > swap.at)) swap = e;
  });
  if (swap && kept.indexOf(swap) === -1) kept.push(swap);
  return kept;
}
function collectStateIds(state) {
  const ids = new Map();
  const add = function (id, kind) { if (typeof id === 'string' && id && !ids.has(id)) ids.set(id, kind); };
  ((state && state.trips) || []).forEach(function (t) {
    add(t.id, 'trip');
    (t.members || []).concat(t.deletedMembers || []).forEach(function (m) { add(m.id, 'member'); });
    (t.expenses || []).forEach(function (r) { add(r.id, 'expense'); });
    (t.topups || []).forEach(function (r) { add(r.id, 'topup'); });
    (t.settlementPaid || []).forEach(function (r) { add(r.id, 'settlementPaid'); });
  });
  ((state && state.customCurrencies) || []).forEach(function (c) { if (c && c.code) add('currency:' + String(c.code).toUpperCase(), 'customCurrency'); });
  ((state && state.favoriteDestinations) || []).forEach(function (d) { if (d) add(d.id, 'favoriteDestination'); });
  return ids;
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}
function snapshotFingerprint(prev) { /* v7.9 快照指紋：回復時核對管理人確認的是同一代，快照被新推播換掉就擋下 */
  if (!prev || !prev.state) return '';
  return sha256Hex('snapshot:' + String(prev.at || '') + ':' + JSON.stringify(prev.state));
}
function prevInfoFields(record) {
  if (!record || !record.prev || !record.prev.state) return {};
  return { hasPrev: true, prevAt: record.prev.at || null, prevFingerprint: snapshotFingerprint(record.prev), prevCount: retainPrevList(Array.isArray(record.prevList) ? record.prevList : [record.prev]).length };
}
function roomKey(roomId) {
  return 'ledger:v1:' + sha256Hex(roomId);
}
function verifierFor(salt, secret) {
  return sha256Hex(salt + secret); /* 舊紀錄相容 */
}
function scryptVerifier(salt, secret) {
  return crypto.scryptSync(String(secret), salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
}
function secretMatches(record, secret) {
  if (!record || typeof record.salt !== 'string' || typeof record.verifier !== 'string') return false;
  const expected = Buffer.from(record.verifier, 'hex');
  const actual = Buffer.from(record.algo === 'scrypt' ? scryptVerifier(record.salt, secret) : verifierFor(record.salt, secret), 'hex');
  if (expected.length !== actual.length || expected.length === 0) return false;
  return crypto.timingSafeEqual(expected, actual);
}
function makeRoleVerifier(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { algo: 'scrypt', salt, verifier: scryptVerifier(salt, secret) };
}
function roleSecretMatches(entry, secret) {
  if (!entry || typeof entry.salt !== 'string' || typeof entry.verifier !== 'string') return false;
  const expected = Buffer.from(entry.verifier, 'hex');
  const actual = Buffer.from(entry.algo === 'scrypt' ? scryptVerifier(entry.salt, secret) : verifierFor(entry.salt, secret), 'hex');
  return expected.length === actual.length && expected.length > 0 && crypto.timingSafeEqual(expected, actual);
}
/* 回傳 'admin'|'member'|'readonly'|null。舊 v5 紀錄（單一 verifier）視為管理人，相容升級。 */
const DUMMY_VERIFIER = { algo: 'scrypt', salt: '0'.repeat(32), verifier: '0'.repeat(64) };
function roleOf(record, secret) {
  /* v6.8 固定跑滿三次驗證：不存在/錯碼/任一角色耗時一致，不洩漏房間存在與角色 */
  let found = null;
  if (record && record.roles && typeof record.roles === 'object') {
    for (const role of ['admin', 'member', 'readonly']) {
      if (roleSecretMatches(record.roles[role] || DUMMY_VERIFIER, secret) && record.roles[role]) found = role;
    }
    return found;
  }
  if (record && secretMatches(record, secret)) found = 'admin';
  roleSecretMatches(DUMMY_VERIFIER, secret);
  roleSecretMatches(DUMMY_VERIFIER, secret);
  if (!record) roleSecretMatches(DUMMY_VERIFIER, secret);
  return found;
}
/* 驗證一組角色碼：同 roomId、三碼 secret 互不相同、admin 與主 code 一致（create 時）。 */
function parseRoleCodes(codes, roomId, adminSecret) {
  if (!codes || typeof codes !== 'object') return null;
  const out = {};
  const secrets = new Set();
  for (const role of ['admin', 'member', 'readonly']) {
    const parsed = parseSyncCode(codes[role]);
    if (!parsed || parsed.roomId !== roomId || secrets.has(parsed.secret)) return null;
    secrets.add(parsed.secret);
    out[role] = parsed;
  }
  if (adminSecret && out.admin.secret !== adminSecret) return null;
  return out;
}
function fail(status, error, extra) {
  return { status, body: Object.assign({ error }, extra || {}) };
}
/* v7.7 429 統一帶 Retry-After（RFC 6585 §4）：body retryAfterSec＋標頭，
   前端退避尊重伺服器秒數，不猜、不每 20 秒重打限流。 */
function fail429(error, retryAfterSec, extra) {
  const sec = Math.max(1, Math.ceil(Number(retryAfterSec) || RATE_LIMIT_WINDOW_SEC));
  const r = fail(429, error, Object.assign({}, extra || {}, { retryAfterSec: sec }));
  r.headers = { 'Retry-After': String(sec) };
  return r;
}
function retryAfterUntil(resetAt) { return Math.max(1, Math.ceil(((Number(resetAt) || 0) - Date.now()) / 1000)); }

/* ---------- 儲存層介面：get / cas / incrExpire（mock 與 Neon 同介面） ---------- */
/* cas(key, expectedVersion, value)：expectedVersion=null 表示「不存在才寫」；
   整數表示「現有紀錄 version 相同才寫」。回傳是否寫入成功。 */
function createMemoryStore(options) {
  const opts = options || {};
  const data = new Map();
  const counters = new Map();
  const nowFn = typeof opts.now === 'function' ? opts.now : Date.now;
  return {
    _data: data,
    async get(key) {
      return data.has(key) ? data.get(key) : null;
    },
    async getMeta(key) { /* v7.6 pull 版本先查：只回版本/驗證材料/墓碑數，不撈整本帳 */
      if (!data.has(key)) return null;
      let r; try { r = JSON.parse(data.get(key)); } catch (e) { return { corrupt: true }; }
      if (!r || typeof r !== 'object') return { corrupt: true };
      return { version: r.version, roles: r.roles, salt: r.salt, verifier: r.verifier, algo: r.algo,
        tombstoneCount: r.state && Array.isArray(r.state.deletedIds) ? r.state.deletedIds.length : 0 };
    },
    async cas(key, expectedVersion, value) {
      const current = data.has(key) ? data.get(key) : null;
      if (expectedVersion === null) {
        if (current !== null) return false;
      } else {
        if (current === null) return false;
        let parsed;
        try { parsed = JSON.parse(current); } catch (e) { return false; }
        if (!parsed || parsed.version !== expectedVersion) return false;
      }
      data.set(key, value);
      return true;
    },
    async deleteLineBindings(roomKeyValue) { this._deletedLineBindings = (this._deletedLineBindings||[]).concat(roomKeyValue); }, /* v8.5 測試用記錄 */
    async ensureVapidConfig() { if (!this._vapid) { const wp=require('web-push'); const k=wp.generateVAPIDKeys(); this._vapid={publicKey:k.publicKey,privateKey:k.privateKey,subject:'https://family-ledger-six-black.vercel.app/'}; } return this._vapid; },
    async incrExpire(key, windowSec, amount, cap) { /* v8.1 amount 以量計；v8.2 cap 封頂防溢位 */
      const amt = Number.isInteger(amount) && amount > 0 ? amount : 1;
      const capVal = Number.isInteger(cap) && cap > 0 ? Math.min(cap, RATE_COUNTER_CAP) : RATE_COUNTER_CAP;
      const now = nowFn();
      /* v7.1 限流表定期清理：累積過多時掃掉已過期列，不無限成長 */
      if (counters.size > 1000) {
        counters.forEach(function (v, k) { if (v.expiresAt <= now) counters.delete(k); });
      }
      let entry = counters.get(key);
      if (!entry || entry.expiresAt <= now) {
        entry = { count: 0, expiresAt: now + windowSec * 1000 };
        counters.set(key, entry);
      }
      entry.count = Math.min(entry.count + amt, capVal); /* v8.2 封頂，不溢位 */
      return entry.count;
    },
    _counters: counters,
    dump() {
      return Array.from(data.entries()).map(function (kv) { return kv[0] + '=' + kv[1]; }).join('\n');
    },
  };
}

/* Neon Postgres 儲存：兩張表，第一次查詢時自動建立（CREATE TABLE IF NOT EXISTS），
   不需 Cc 手跑 migration。帳本一房一列：record JSONB 存完整紀錄（含三角色 verifier
   與 state），version 欄位鏡像 record.version 供 SQL CAS；rate limit 一鍵一列。 */
const NEON_SCHEMA_SQL = [
  'CREATE TABLE IF NOT EXISTS family_ledger_rooms (' +
    'room_key text PRIMARY KEY, ' +
    'version bigint NOT NULL, ' +
    'record jsonb NOT NULL, ' +
    'updated_at timestamptz NOT NULL DEFAULT now())',
  'CREATE TABLE IF NOT EXISTS family_ledger_push_config (' +
    'id integer PRIMARY KEY, public_key text NOT NULL, private_key text NOT NULL, subject text NOT NULL)',
  'CREATE TABLE IF NOT EXISTS family_ledger_rate_limits (' +
    'rate_key text PRIMARY KEY, ' +
    'window_start timestamptz NOT NULL, ' +
    'count bigint NOT NULL)', /* v8.2 新表直接 bigint，計數不溢位 */
];

/* v8.2 既有表遷移：count integer 改 bigint。ALTER TYPE 對已是 bigint 的欄位
   重跑無害（冪等）；ensureSchema 內失敗只吞掉不擋服務（封頂值小於 int32
   上限，遷移未完成期間計數仍安全），下次冷啟動再試。 */
const NEON_RATE_COUNTER_MIGRATION_SQL =
  'ALTER TABLE family_ledger_rate_limits ALTER COLUMN count TYPE bigint';

function createNeonStore(env, sqlImpl) {
  const source = env || {};
  const connectionString = source.DATABASE_URL || source.POSTGRES_URL || '';
  if (!connectionString && !sqlImpl) return null;
  let sql = sqlImpl || null;
  let schemaReady = null;
  let rateLimitCalls = 0; /* v7.1 */
  function getSql() {
    if (!sql) {
      // 延遲載入：本機測試注入 mock 時不需安裝套件；Vercel 部署依 package.json 安裝。
      const neon = require('@neondatabase/serverless').neon;
      sql = neon(connectionString);
    }
    return sql;
  }
  async function query(text, params) {
    const client = getSql();
    const rows = await client.query(text, params || []);
    return Array.isArray(rows) ? rows : [];
  }
  async function ensureSchema() {
    if (!schemaReady) {
      schemaReady = (async function () {
        for (const statement of NEON_SCHEMA_SQL) await query(statement, []);
        try { /* v8.2 先查型別，已是 bigint 就不 ALTER，避免每次冷啟動鎖表；失敗不擋服務，封頂保底 */
          const cols = await query(
            "SELECT data_type FROM information_schema.columns WHERE table_name = 'family_ledger_rate_limits' AND column_name = 'count'", []);
          if (cols.length && cols[0].data_type !== 'bigint') await query(NEON_RATE_COUNTER_MIGRATION_SQL, []);
        } catch (e) {}
      })().catch(function (err) {
        schemaReady = null; // 下次請求重試，不把暫時失敗永久快取
        throw err;
      });
    }
    return schemaReady;
  }
  return {
    async get(key) {
      await ensureSchema();
      const rows = await query(
        'SELECT record FROM family_ledger_rooms WHERE room_key = $1',
        [key]
      );
      if (!rows.length || rows[0].record == null) return null;
      return typeof rows[0].record === 'string'
        ? rows[0].record
        : JSON.stringify(rows[0].record);
    },
    async getMeta(key) { /* v7.6 只查版本欄與驗證材料，輪詢未變更不傳整本 record，省 Neon egress */
      await ensureSchema();
      const rows = await query(
        "SELECT version, record->'roles' AS roles, record->>'salt' AS salt, record->>'verifier' AS verifier, " +
        "record->>'algo' AS algo, CASE WHEN jsonb_typeof(record->'state'->'deletedIds') = 'array' " +
        "THEN jsonb_array_length(record->'state'->'deletedIds') ELSE 0 END AS tombstone_count " +
        'FROM family_ledger_rooms WHERE room_key = $1',
        [key]
      );
      if (!rows.length) return null;
      const r = rows[0];
      return { version: Number(r.version), roles: r.roles || undefined, salt: r.salt || undefined,
        verifier: r.verifier || undefined, algo: r.algo || undefined,
        tombstoneCount: Number(r.tombstone_count) || 0 };
    },
    async cas(key, expectedVersion, value) {
      await ensureSchema();
      let version = 0;
      try { version = Number(JSON.parse(value).version) || 0; } catch (e) { return false; }
      if (expectedVersion === null) {
        const rows = await query(
          'INSERT INTO family_ledger_rooms (room_key, version, record) ' +
          'VALUES ($1, $2, $3::jsonb) ON CONFLICT (room_key) DO NOTHING RETURNING room_key',
          [key, version, value]
        );
        return rows.length === 1;
      }
      const rows = await query(
        'UPDATE family_ledger_rooms SET version = $2, record = $3::jsonb, updated_at = now() ' +
        'WHERE room_key = $1 AND version = $4 RETURNING room_key',
        [key, version, value, expectedVersion]
      );
      return rows.length === 1;
    },
    async deleteLineBindings(roomKeyValue) { /* v8.5 換碼撤銷LINE綁定 */
      await ensureSchema();
      try { await query('DELETE FROM family_ledger_line_bindings WHERE room_key = $1', [roomKeyValue]); } catch (e) { if (!/does not exist|relation/.test(String(e&&e.message||e))) throw e; }
    },
    async ensureVapidConfig() { /* v8.5 後台自動產生VAPID,私鑰只存Neon不進聊天/檔案/前端 */
      await ensureSchema();
      let rows = await query('SELECT public_key, private_key, subject FROM family_ledger_push_config WHERE id = 1', []);
      if (!rows.length) {
        const wp = require('web-push'); const k = wp.generateVAPIDKeys();
        await query('INSERT INTO family_ledger_push_config (id, public_key, private_key, subject) VALUES (1,$1,$2,$3) ON CONFLICT (id) DO NOTHING',
          [k.publicKey, k.privateKey, 'https://family-ledger-six-black.vercel.app/']);
        rows = await query('SELECT public_key, private_key, subject FROM family_ledger_push_config WHERE id = 1', []);
      }
      if (!rows.length) return null;
      return { publicKey: rows[0].public_key, privateKey: rows[0].private_key, subject: rows[0].subject };
    },
    async incrExpire(key, windowSec, amount, cap) { /* v8.1 amount 走參數 $3；v8.2 cap 走 $4，LEAST 封頂 */
      const amt = Number.isInteger(amount) && amount > 0 ? amount : 1;
      const capVal = Number.isInteger(cap) && cap > 0 ? Math.min(cap, RATE_COUNTER_CAP) : RATE_COUNTER_CAP;
      await ensureSchema();
      /* v7.1 限流表定期清理舊列（每 100 次清一天前），失敗不擋同步 */
      rateLimitCalls += 1;
      if (rateLimitCalls % 100 === 0) {
        try { await query("DELETE FROM family_ledger_rate_limits WHERE window_start < now() - interval '1 day'", []); } catch (e) {}
      }
      const rows = await query(
        'INSERT INTO family_ledger_rate_limits (rate_key, window_start, count) ' +
        'VALUES ($1, now(), LEAST($3::bigint, $4::bigint)) ' +
        'ON CONFLICT (rate_key) DO UPDATE SET ' +
        'count = LEAST(CASE WHEN family_ledger_rate_limits.window_start <= now() - ($2 || \' seconds\')::interval ' +
        'THEN $3::bigint ELSE family_ledger_rate_limits.count + $3::bigint END, $4::bigint), ' +
        'window_start = CASE WHEN family_ledger_rate_limits.window_start <= now() - ($2 || \' seconds\')::interval ' +
        'THEN now() ELSE family_ledger_rate_limits.window_start END ' +
        'RETURNING count',
        [key, String(windowSec), amt, capVal]
      );
      return rows.length ? Number(rows[0].count) || 0 : 0;
    },
  };
}

/* ---------- 輸入驗證 ---------- */
function deepValidate(value, depth) {
  if (depth > 12) return '帳本格式錯誤：巢狀太深';
  if (typeof value === 'string') return value.length > 10000 ? '帳本格式錯誤：文字欄位太長' : '';
  if (typeof value === 'number') return isFinite(value) ? '' : '帳本格式錯誤：數字異常';
  if (Array.isArray(value)) {
    for (const v of value) { const e = deepValidate(v, depth + 1); if (e) return e; }
    return '';
  }
  if (value && typeof value === 'object') {
    for (const k of Object.keys(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') return '帳本格式錯誤：不允許的欄位';
      const e = deepValidate(value[k], depth + 1); if (e) return e;
    }
  }
  return '';
}
function isValidDateStr(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(v + 'T00:00:00Z');
  return !isNaN(d) && d.toISOString().slice(0, 10) === v;
}
const RESERVED_IDS = ['__proto__', 'constructor', 'prototype', '__pool__'];
function validateState(state) {
  const deepErr = deepValidate(state, 0);
  if (deepErr) return deepErr;
  if (!state || typeof state !== 'object' || Array.isArray(state)) {
    return '帳本格式錯誤：state 必須是物件';
  }
  if (!Array.isArray(state.trips)) return '帳本格式錯誤：trips 必須是陣列';
  if (state.trips.length > MAX_TRIPS) return '帳本太大了：行程數超過上限';
  if (state.deletedIds !== undefined && !Array.isArray(state.deletedIds)) {
    return '帳本格式錯誤：deletedIds 必須是陣列';
  }
  if (Array.isArray(state.deletedIds) && state.deletedIds.length > MAX_DELETED_IDS) {
    return '帳本太大了：刪除紀錄超過上限';
  }
  if (state.customCurrencies !== undefined) {
    if (!Array.isArray(state.customCurrencies) || state.customCurrencies.length > 100) return '帳本格式錯誤：自訂幣種異常';
    const seenCurrencyCodes = new Set();
    for (const c of state.customCurrencies) {
      if (c && seenCurrencyCodes.has(c.code)) return '帳本格式錯誤：自訂幣種代碼重複';
      if (c) seenCurrencyCodes.add(c.code);
      if (!c || typeof c !== 'object' || !/^[A-Z]{3}$/.test(String(c.code || ''))) return '帳本格式錯誤：自訂幣種代碼異常';
      if (/[<>&"'\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(String(c.symbol || '')) || String(c.symbol || '').length > 8) return '帳本格式錯誤：幣種符號異常';
      if (/[<>\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(String(c.name || '')) || String(c.name || '').length > 30) return '帳本格式錯誤：幣種名稱異常';
    }
  }
  if (state.favoriteDestinations !== undefined) {
    if (!Array.isArray(state.favoriteDestinations) || state.favoriteDestinations.length > 100) return '帳本格式錯誤：常用目的地異常';
    const seenFavIds = new Set();
    for (const d of state.favoriteDestinations) {
      if (d && d.id) { if (seenFavIds.has(d.id)) return '帳本格式錯誤：常用目的地 id 重複'; seenFavIds.add(d.id); } /* v6.9 */
      if (!d || typeof d !== 'object' || typeof d.name !== 'string' || !d.name || d.name.length > 100) return '帳本格式錯誤：常用目的地異常';
      if (d.id !== undefined && (typeof d.id !== 'string' || d.id.length > MAX_ID_LENGTH)) return '帳本格式錯誤：常用目的地異常';
      if (d.updatedAt !== undefined && typeof d.updatedAt !== 'number') return '帳本格式錯誤：常用目的地時間異常';
      if (/[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(d.name)) return '帳本格式錯誤：常用目的地異常';
    }
  }
  if (Array.isArray(state.deletedIds)) {
    const seenTomb = new Set(); const TOMB_KINDS = ['trip','member','expense','topup','settlementPaid','customCurrency','favoriteDestination'];
    for (const d of state.deletedIds) {
      if (!d || typeof d !== 'object' || typeof d.id !== 'string' || !d.id || d.id.length > MAX_ID_LENGTH) return '帳本格式錯誤：刪除紀錄異常';
      if (seenTomb.has(d.id)) return '帳本格式錯誤：刪除紀錄重複'; seenTomb.add(d.id); /* v7.4 */
      if (d.kind !== undefined && !TOMB_KINDS.includes(d.kind)) return '帳本格式錯誤：刪除紀錄類型異常';
      if (d.updatedAt !== undefined && typeof d.updatedAt !== 'number') return '帳本格式錯誤：刪除紀錄時間異常';
      if (d.deletedBy !== undefined && (typeof d.deletedBy !== 'string' || d.deletedBy.length > MAX_ID_LENGTH)) return '帳本格式錯誤：刪除者異常';
      if (d.label !== undefined && (typeof d.label !== 'string' || d.label.length > 200 || /[\r\n\u0000-\u001F]/.test(d.label))) return '帳本格式錯誤：刪除標籤異常';
      if (d.amount !== undefined && (typeof d.amount !== 'number' || !isFinite(d.amount) || d.amount < 0)) return '帳本格式錯誤：刪除金額異常';
      if (d.tripId !== undefined && (typeof d.tripId !== 'string' || d.tripId.length > MAX_ID_LENGTH)) return '帳本格式錯誤：刪除行程異常';
      if (d.snapshot !== undefined) { const sn=d.snapshot;
        if (!sn || typeof sn !== 'object' || Array.isArray(sn) || sn.id !== d.id || JSON.stringify(sn).length > 20000) return '帳本格式錯誤：刪除還原快照異常';
        if (typeof sn.amount !== 'number' || !isFinite(sn.amount) || sn.amount < 0 || sn.amount > 1e12) return '帳本格式錯誤：刪除還原快照金額異常'; /* v8.5 快照同正式紀錄驗證 */
        if (sn.date !== undefined && sn.date !== '' && !isValidDateStr(sn.date)) return '帳本格式錯誤：刪除還原快照日期異常';
        for (const sk of ['note','category','payer','memberId','createdBy','updatedBy']) if (sn[sk] !== undefined && (typeof sn[sk] !== 'string' || sn[sk].length > 200 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(sn[sk]))) return '帳本格式錯誤：刪除還原快照欄位異常';
        if (sn.participants !== undefined && (!Array.isArray(sn.participants) || sn.participants.length > MAX_MEMBERS_PER_TRIP || sn.participants.some(function(x){return typeof x!=='string'||x.length>MAX_ID_LENGTH;}))) return '帳本格式錯誤：刪除還原快照分攤異常';
        if (sn.custom !== undefined && sn.custom !== null) { if (typeof sn.custom !== 'object' || Array.isArray(sn.custom)) return '帳本格式錯誤：刪除還原快照自訂分攤異常';
          const cv=sn.custom.values||{}; if (typeof cv!=='object'||Array.isArray(cv)||Object.keys(cv).length>MAX_MEMBERS_PER_TRIP||Object.values(cv).some(function(v){return typeof v!=='number'||!isFinite(v)||v<0;})) return '帳本格式錯誤：刪除還原快照自訂分攤異常'; }
      }
    }
  }
  if (state.updatedAt !== undefined && typeof state.updatedAt !== 'number') return '帳本格式錯誤：更新時間異常';
  if (state.rate !== undefined && (typeof state.rate !== 'number' || !isFinite(state.rate))) return '帳本格式錯誤：匯率異常';
  if (state.activeTripId !== undefined && state.activeTripId !== null && (typeof state.activeTripId !== 'string' || state.activeTripId.length > MAX_ID_LENGTH)) return '帳本格式錯誤：目前行程異常';
  let records = 0;
  let totalMarks = 0;
  const seenTripIds = new Set(); const seenGlobalIds = new Set(); /* v6.9 全帳本 ID 唯一，墓碑不跨行程誤刪 */
  for (let i = 0; i < state.trips.length; i++) {
    const trip = state.trips[i];
    if (!trip || typeof trip !== 'object' || Array.isArray(trip)) {
      return '帳本格式錯誤：行程必須是物件';
    }
    const lists = ['members', 'deletedMembers', 'expenses', 'topups', 'settlementPaid'];
    for (let j = 0; j < lists.length; j++) {
      const value = trip[lists[j]];
      if (value !== undefined && !Array.isArray(value)) {
        return '帳本格式錯誤：' + lists[j] + ' 必須是陣列';
      }
    }
    if (Array.isArray(trip.members) && trip.members.length > MAX_MEMBERS_PER_TRIP) {
      return '帳本太大了：單一行程成員數超過上限';
    }
    // v6.3 schema：金額/日期/分攤/幣種符號，防惡意團員污染與 XSS
    for (const listName of ['expenses', 'topups']) {
      for (const r of (Array.isArray(trip[listName]) ? trip[listName] : [])) {
        if (!r || typeof r !== 'object' || Array.isArray(r)) return '帳本格式錯誤：紀錄必須是物件';
        if (typeof r.amount !== 'number' || !isFinite(r.amount) || r.amount < 0 || r.amount > 1e12) return '帳本格式錯誤：金額異常';
        if (r.updatedAt !== undefined && typeof r.updatedAt !== 'number') return '帳本格式錯誤：紀錄更新時間異常';
        for (const bk of ['createdBy','updatedBy']) if (r[bk] !== undefined && (typeof r[bk] !== 'string' || r[bk].length > MAX_ID_LENGTH || /[\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(r[bk]))) return '帳本格式錯誤：紀錄操作者異常'; /* v8.4 */
        if (r.date !== undefined && r.date !== '' && !/^\d{4}-\d{2}-\d{2}$/.test(String(r.date))) return '帳本格式錯誤：日期格式異常';
        if (r.participants !== undefined) {
          if (!Array.isArray(r.participants) || r.participants.length > MAX_MEMBERS_PER_TRIP) return '帳本格式錯誤：分攤成員異常';
          const seen = new Set();
          for (const pid of r.participants) { if (typeof pid !== 'string' || seen.has(pid)) return '帳本格式錯誤：分攤成員重複或異常'; seen.add(pid); }
        }
      }
    }
    // v6.5 完整 schema：型別/日期有效/ID唯一/付款人存在/自訂分攤非負，防污染結算與渲染崩潰
    if (typeof trip.id !== 'string' || !trip.id || trip.id.length > MAX_ID_LENGTH || RESERVED_IDS.includes(trip.id)) return '帳本格式錯誤：行程 id 異常';
    if (seenTripIds.has(trip.id) || seenGlobalIds.has(trip.id)) return '帳本格式錯誤：行程 id 重複';
    seenTripIds.add(trip.id); seenGlobalIds.add(trip.id);
    if (trip.name !== undefined && (typeof trip.name !== 'string' || trip.name.length > 100 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(trip.name))) return '帳本格式錯誤：行程名稱異常';
    if (trip.destination !== undefined && (typeof trip.destination !== 'string' || trip.destination.length > 100 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(trip.destination))) return '帳本格式錯誤：目的地異常'; /* v6.9 */
    if (trip.theme !== undefined && (typeof trip.theme !== 'string' || trip.theme.length > 50 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(trip.theme))) return '帳本格式錯誤：主題異常';
    for (const dk of ['startDate', 'endDate']) {
      if (trip[dk] !== undefined && trip[dk] !== '' && trip[dk] !== null && !isValidDateStr(trip[dk])) return '帳本格式錯誤：行程日期異常';
    }
    if (trip.updatedAt !== undefined && typeof trip.updatedAt !== 'number') return '帳本格式錯誤：行程更新時間異常';
    if (trip.budget !== undefined) {
      if (!trip.budget || typeof trip.budget !== 'object' || Array.isArray(trip.budget)) return '帳本格式錯誤：預算異常';
      if (trip.budget.total !== undefined && (typeof trip.budget.total !== 'number' || !isFinite(trip.budget.total) || trip.budget.total < 0 || trip.budget.total > 1e12)) return '帳本格式錯誤：預算異常';
      if (trip.budget.byCategory !== undefined) {
        if (!trip.budget.byCategory || typeof trip.budget.byCategory !== 'object' || Array.isArray(trip.budget.byCategory)) return '帳本格式錯誤：預算異常';
        const catKeys = Object.keys(trip.budget.byCategory);
        if (catKeys.length > 50) return '帳本格式錯誤：預算分類過多';
        for (const k of catKeys) {
          const v = trip.budget.byCategory[k];
          if (k.length > 50 || typeof v !== 'number' || !isFinite(v) || v < 0 || v > 1e12) return '帳本格式錯誤：預算異常';
        }
      }
    }
    if (trip.fx !== undefined) {
      if (!trip.fx || typeof trip.fx !== 'object' || Array.isArray(trip.fx)) return '帳本格式錯誤：匯率異常';
      for (const ck of ['from', 'to']) {
        if (trip.fx[ck] !== undefined && !/^[A-Z]{3}$/.test(String(trip.fx[ck]))) return '帳本格式錯誤：幣種異常';
      }
      if (trip.fx.rate !== undefined && (typeof trip.fx.rate !== 'number' || !isFinite(trip.fx.rate) || trip.fx.rate < 0 || trip.fx.rate > 1e6)) return '帳本格式錯誤：匯率異常';
      if (trip.fx.source !== undefined && trip.fx.source !== null && (typeof trip.fx.source !== 'string' || trip.fx.source.length > 100 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(trip.fx.source))) return '帳本格式錯誤：匯率來源異常'; /* v6.9 */
      if (trip.fx.error !== undefined && trip.fx.error !== null && (typeof trip.fx.error !== 'string' || trip.fx.error.length > 200 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(trip.fx.error))) return '帳本格式錯誤：匯率錯誤欄位異常';
      if (trip.fx.mode !== undefined && !['auto','manual'].includes(trip.fx.mode)) return '帳本格式錯誤：匯率模式異常';
    }
    if (Array.isArray(trip.deletedMembers) && trip.deletedMembers.length > 200) return '帳本格式錯誤：已刪除成員過多';
    const memberIds = new Set();
    for (const m of [].concat(trip.members||[], trip.deletedMembers||[])) {
      if (!m || typeof m.id !== 'string' || !m.id || m.id.length > MAX_ID_LENGTH || RESERVED_IDS.includes(m.id) || typeof m.name !== 'string' || !m.name || m.name.length > 50 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(m.name)) return '帳本格式錯誤：成員異常';
      if (m.updatedAt !== undefined && typeof m.updatedAt !== 'number') return '帳本格式錯誤：成員更新時間異常';
      if (memberIds.has(m.id) || seenGlobalIds.has(m.id)) return '帳本格式錯誤：成員 id 重複或同時在成員與已刪除名單';
      memberIds.add(m.id); seenGlobalIds.add(m.id);
    }
    const seenIds = new Set();
    for (const listName of ['expenses','topups']) {
      for (const r of (Array.isArray(trip[listName]) ? trip[listName] : [])) {
        if (typeof r.id !== 'string' || !r.id || r.id.length > MAX_ID_LENGTH || RESERVED_IDS.includes(r.id) || seenIds.has(r.id) || seenGlobalIds.has(r.id)) return '帳本格式錯誤：紀錄 id 重複或異常';
        seenIds.add(r.id); seenGlobalIds.add(r.id);
        if (r.note !== undefined && (typeof r.note !== 'string' || r.note.length > 500 || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(r.note))) return '帳本格式錯誤：說明異常'; /* v6.9 防分享文字偽造 */
        if (r.category !== undefined && (typeof r.category !== 'string' || r.category.length > 50 || RESERVED_IDS.includes(r.category) || /[\r\n\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(r.category))) return '帳本格式錯誤：分類異常';
        if (r.date) { const d = new Date(r.date + 'T00:00:00Z'); if (isNaN(d) || d.toISOString().slice(0,10) !== r.date) return '帳本格式錯誤：日期不存在'; }
        if (listName === 'expenses') {
          if (r.payer !== 'pool' && !memberIds.has(r.payer)) return '帳本格式錯誤：付款人不存在';
          if (r.split !== undefined && !['avg','self','custom'].includes(r.split)) return '帳本格式錯誤：分攤方式異常';
          for (const pid of (r.participants||[])) if (!memberIds.has(pid)) return '帳本格式錯誤：分攤成員不存在';
          if (r.custom != null) {
            if (typeof r.custom !== 'object' || !['ratio','amount'].includes(r.custom.type) || !r.custom.values || typeof r.custom.values !== 'object') return '帳本格式錯誤：自訂分攤異常';
            let sum = 0;
            for (const [k,v] of Object.entries(r.custom.values)) {
              if (!memberIds.has(k) || typeof v !== 'number' || !isFinite(v) || v < 0 || v > 1e9) return '帳本格式錯誤：自訂分攤異常'; /* v6.9 ratio 上限 */
              sum += Number(v);
            }
            if (sum <= 0) return '帳本格式錯誤：自訂分攤不能全部是 0';
            if (r.custom.type === 'amount' && sum > Number(r.amount) + 0.01) return '帳本格式錯誤：自訂分攤超過金額';
          }
        } else if (!memberIds.has(r.memberId)) return '帳本格式錯誤：儲值成員不存在';
      }
    }
    // v6.6 結算已付款標記 schema：種類/雙方成員/金額/唯一 id，防惡意團員污染結算畫面
    if (trip.settlementPaid !== undefined) {
      if (!Array.isArray(trip.settlementPaid) || trip.settlementPaid.length > 1000) return '帳本格式錯誤：已付款標記異常';
      const seenMarks = new Set();
      for (const m of trip.settlementPaid) {
        if (!m || typeof m !== 'object' || Array.isArray(m)) return '帳本格式錯誤：已付款標記異常';
        if (typeof m.id !== 'string' || !m.id || m.id.length > MAX_ID_LENGTH || seenMarks.has(m.id) || seenGlobalIds.has(m.id)) return '帳本格式錯誤：已付款標記 id 異常';
        seenMarks.add(m.id); seenGlobalIds.add(m.id);
        if (!['personal', 'pool'].includes(m.kind)) return '帳本格式錯誤：已付款標記種類異常';
        if (typeof m.from !== 'string' || typeof m.to !== 'string' || m.from === m.to) return '帳本格式錯誤：已付款標記雙方異常';
        if (m.kind === 'pool') {
          const topupMark = memberIds.has(m.from) && m.to === '__pool__';
          const refundMark = m.from === '__pool__' && memberIds.has(m.to); /* v6.7 公款退款 */
          if (!topupMark && !refundMark) return '帳本格式錯誤：已付款標記成員不存在';
        } else if (!memberIds.has(m.from) || !memberIds.has(m.to)) return '帳本格式錯誤：已付款標記成員不存在';
        const mAmt = m.amount;
        if (typeof mAmt !== 'number' || !isFinite(mAmt) || mAmt <= 0 || mAmt > 1e12) return '帳本格式錯誤：已付款標記金額異常'; /* v6.9 型別一致 */
        if (m.paid !== undefined && typeof m.paid !== 'boolean') return '帳本格式錯誤：已付款標記狀態異常';
        if (m.paidAt != null && !isFinite(Number(m.paidAt))) return '帳本格式錯誤：已付款標記時間異常';
        if (m.updatedAt != null && !isFinite(Number(m.updatedAt))) return '帳本格式錯誤：已付款標記時間異常';
        if (m.markedBy !== undefined && (typeof m.markedBy !== 'string' || m.markedBy.length > MAX_ID_LENGTH || /[\u0000-\u001F\u202A-\u202E\u2066-\u2069]/.test(m.markedBy))) return '帳本格式錯誤：已付款標記操作者異常'; /* v8.4 */
      }
    }
    totalMarks += (Array.isArray(trip.settlementPaid) ? trip.settlementPaid.length : 0);
    if (totalMarks > MAX_SETTLEMENT_MARKS) return '帳本太大了：已付款標記超過上限';
    records += (Array.isArray(trip.expenses) ? trip.expenses.length : 0);
    records += (Array.isArray(trip.topups) ? trip.topups.length : 0);
    if (records > MAX_RECORDS) return '帳本太大了：消費與儲值總數超過上限';
  }
  return '';
}

/* v7.2b 未驗證前便宜檢查：只看型別與陣列長度（O(行程數)，不逐筆掃紀錄），
   完整 schema 驗證移到身分驗證後，惡意大 payload 不先耗驗證 CPU。
   訊息與 validateState 對應上限一致，既有錯誤碼行為不變。 */
function cheapValidateState(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)) return '帳本格式錯誤：state 必須是物件';
  if (!Array.isArray(state.trips)) return '帳本格式錯誤：trips 必須是陣列';
  if (state.trips.length > MAX_TRIPS) return '帳本太大了：行程數超過上限';
  if (state.deletedIds !== undefined && !Array.isArray(state.deletedIds)) return '帳本格式錯誤：deletedIds 必須是陣列';
  if (Array.isArray(state.deletedIds) && state.deletedIds.length > MAX_DELETED_IDS) return '帳本太大了：刪除紀錄超過上限';
  if (state.customCurrencies !== undefined && (!Array.isArray(state.customCurrencies) || state.customCurrencies.length > 100)) return '帳本格式錯誤：自訂幣種異常';
  if (state.favoriteDestinations !== undefined && (!Array.isArray(state.favoriteDestinations) || state.favoriteDestinations.length > 100)) return '帳本格式錯誤：常用目的地異常';
  let records = 0;
  let marks = 0;
  for (const trip of state.trips) {
    if (!trip || typeof trip !== 'object' || Array.isArray(trip)) return '帳本格式錯誤：行程必須是物件';
    for (const listName of ['members', 'deletedMembers', 'expenses', 'topups', 'settlementPaid']) {
      if (trip[listName] !== undefined && !Array.isArray(trip[listName])) return '帳本格式錯誤：' + listName + ' 必須是陣列';
    }
    if (Array.isArray(trip.members) && trip.members.length > MAX_MEMBERS_PER_TRIP) return '帳本太大了：單一行程成員數超過上限';
    if (Array.isArray(trip.deletedMembers) && trip.deletedMembers.length > 200) return '帳本格式錯誤：已刪除成員過多';
    if (Array.isArray(trip.settlementPaid) && trip.settlementPaid.length > 1000) return '帳本格式錯誤：已付款標記異常';
    records += (Array.isArray(trip.expenses) ? trip.expenses.length : 0) + (Array.isArray(trip.topups) ? trip.topups.length : 0);
    if (records > MAX_RECORDS) return '帳本太大了：消費與儲值總數超過上限';
    marks += Array.isArray(trip.settlementPaid) ? trip.settlementPaid.length : 0;
    if (marks > MAX_SETTLEMENT_MARKS) return '帳本太大了：已付款標記超過上限';
  }
  return '';
}
/* v7.2b 墓碑接近上限警示（後台回應帶欄位，前端節流提示） */
function tombstoneWarningFields(state) {
  const count = state && Array.isArray(state.deletedIds) ? state.deletedIds.length
    : (state && Number.isInteger(state.tombstoneCount) ? state.tombstoneCount : 0); /* v7.6 meta 路徑 */
  if (count < Math.floor(MAX_DELETED_IDS * TOMBSTONE_WARN_RATIO)) return {};
  return {
    tombstoneCount: count,
    tombstoneLimit: MAX_DELETED_IDS,
    tombstoneWarning: '刪除紀錄（墓碑）已累積 ' + count + ' 筆，接近上限 ' + MAX_DELETED_IDS +
      ' 筆。請先匯出備份，並請管理人找時間整理舊行程，避免之後同步被上限擋下。',
  };
}
/* v7.2b 限流鍵 IP 正規化：IPv6 以 /64 為單位，同一網段換尾碼不能繞限流；
   IPv4-mapped IPv6 還原成 IPv4；無法解析時退回原字串小寫。 */
function normalizeIpForRateLimit(ip) {
  let s = String(ip || 'unknown').trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  if (s.startsWith('::ffff:') && /^::ffff:\d+\.\d+\.\d+\.\d+$/.test(s)) return s.slice(7);
  if (!s.includes(':')) return s || 'unknown';
  let head = s, tail = '';
  const dbl = s.indexOf('::');
  if (dbl >= 0) { head = s.slice(0, dbl); tail = s.slice(dbl + 2); }
  const headParts = head ? head.split(':') : [];
  const tailParts = tail ? tail.split(':') : [];
  if (dbl < 0 && headParts.length !== 8) return s;
  if (headParts.length + tailParts.length > 8) return s;
  const groups = headParts.concat(Array(8 - headParts.length - tailParts.length).fill('0'), tailParts);
  if (groups.length !== 8 || groups.some(function (g) { return !/^[0-9a-f]{1,4}$/.test(g); })) return s;
  return 'v6:' + groups.slice(0, 4).map(function (g) { return parseInt(g, 16).toString(16); }).join(':') + '::/64';
}

/* ---------- 核心處理（可注入 store / env / ip，測試不連網） ---------- */
async function handleLedgerRequest(input, deps) {
  const options = deps || {};
  const store = options.store || createNeonStore(options.env || process.env, options.sqlImpl);
  if (!store) {
    return fail(503, '家族同步後台尚未設定完成（儲存服務未連接），請先完成後台設定再試');
  }
  const rateMax = Number(options.rateLimitMax) > 0 ? Number(options.rateLimitMax) : RATE_LIMIT_MAX;
  const ip = normalizeIpForRateLimit((input && input.ip) || 'unknown'); /* v7.2b IPv6 /64 正規化 */

  /* v8.1 限流順序（便宜、總量先行，貴的後行；OWASP API4）：
     1) body 大小（不解析先擋，4MB 上限）
     2) 全域每 IP 限流 —— 在 JSON 解析／動作／同步碼格式檢查之前，
        格式錯誤的請求也計入總量，不能用壞格式無限打；同時全域先於
        per-room，換 roomId 亂打不會先在限流表製造一堆 per-room 列。
     3) JSON 解析與格式檢查（便宜）
     4) per-room 限流（需要 roomId）
     5) 便宜 schema 檢查、建房每 IP 每分鐘
     6) 身分驗證與完整 schema（createRoom/pushRoom 內，scrypt 在預算檢查之後） */
  let body = input && input.body;
  if (typeof body === 'string' || Buffer.isBuffer(body)) {
    const byteLength = Buffer.isBuffer(body) ? body.length : Buffer.byteLength(body, 'utf8');
    if (byteLength > MAX_BODY_BYTES) return fail(413, '傳送的帳本太大了（超過 4MB），請先匯出備份再聯絡管理者');
  } else if (body && typeof body === 'object') {
    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > MAX_BODY_BYTES) {
      return fail(413, '傳送的帳本太大了（超過 4MB），請先匯出備份再聯絡管理者');
    }
  } else {
    return fail(400, '請求格式錯誤：缺少內容');
  }
  let globalCount;
  try {
    globalCount = await store.incrExpire('ratelimit:global:v1:' + sha256Hex(ip), RATE_LIMIT_WINDOW_SEC);
  } catch (e) { return fail(502, '儲存服務暫時無法連線，請稍後再試'); }
  const globalMax = Number(options.globalRateLimitMax) > 0 ? Number(options.globalRateLimitMax) : GLOBAL_RATE_LIMIT_MAX;
  if (globalCount > globalMax) return fail429('同步太頻繁了，請等一分鐘再試', RATE_LIMIT_WINDOW_SEC);
  /* v8.2 Content-Type 檢查：HTTP 進來的請求（handler 帶 contentType 欄位）必須是
     application/json（可帶 charset），其他型別直接 400 不解析。放在全域限流之後，
     壞型別請求照樣計入總量；前端 fetch 本來就送 application/json，不受影響。 */
  if (input && Object.prototype.hasOwnProperty.call(input, 'contentType')) {
    const mediaType = String(input.contentType || '').split(';')[0].trim().toLowerCase();
    if (mediaType !== 'application/json') {
      return fail(400, '請求格式錯誤：Content-Type 必須是 application/json');
    }
  }
  if (typeof body === 'string' || Buffer.isBuffer(body)) {
    try { body = JSON.parse(Buffer.isBuffer(body) ? body.toString('utf8') : body); }
    catch (e) { return fail(400, '請求格式錯誤：不是有效的 JSON'); }
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return fail(400, '請求格式錯誤：內容必須是物件');
  }
  const action = body.action;
  if (!['create','pull','push','rotate','restore','pushConfig','pushSubscribe','pushUnsubscribe','pushNotify','pushTest'].includes(action)) { /* v8.4 推播 */
    return fail(400, '請求格式錯誤：不支援的動作');
  }
  const parsed = parseSyncCode(body.code);
  if (!parsed) {
    return fail(400, '同步碼格式或檢查碼錯誤，請檢查是否打錯字（注意沒有 0、O、1、I、L）');
  }
  if (action === 'create' && !parseRoleCodes(body.codes, parsed.roomId, parsed.secret)) { /* v6.8 建房一律三角色碼，防團員碼搶房升管理人 */
    return fail(400, '角色碼格式錯誤：管理人／團員／唯讀碼必須是同一本帳且互不相同');
  }
  if (action === 'rotate' && !parseRoleCodes(body.newCodes, parsed.roomId, null)) {
    return fail(400, '新角色碼格式錯誤：必須是同一本帳且互不相同');
  }
  const idempotencyKey = parseIdempotencyKey(body.idempotencyKey); /* v7.5 */
  if (idempotencyKey === false) return fail(400, '請求格式錯誤：冪等鍵格式異常，請重新整理後再試');
  const key = roomKey(parsed.roomId);
  const rateKey = 'ratelimit:v1:' + sha256Hex(ip + ':' + sha256Hex(parsed.roomId));
  let rateCount;
  try {
    rateCount = await store.incrExpire(rateKey, RATE_LIMIT_WINDOW_SEC);
  } catch (e) {
    return fail(502, '儲存服務暫時無法連線，請稍後再試');
  }
  if (rateCount > rateMax) {
    return fail429('同步太頻繁了，請等一分鐘再試', RATE_LIMIT_WINDOW_SEC);
  }
  /* v7.2b 未驗證前只做便宜檢查（body 大小已在解析前擋、陣列長度上限先行）；
     完整 schema 驗證移到身分驗證後（push/createRoom 內），錯誤碼行為見 v72b 測試。 */
  if (action === 'create' || action === 'push') {
    const cheapError = cheapValidateState(body.state);
    if (cheapError) return fail(400, cheapError);
  }
  if (action === 'create') {
    let createCount;
    try {
      createCount = await store.incrExpire('ratelimit:create:v1:' + sha256Hex(ip), RATE_LIMIT_WINDOW_SEC);
    } catch (e) { return fail(502, '儲存服務暫時無法連線，請稍後再試'); }
    const createMax = Number(options.createRateLimitMax) > 0 ? Number(options.createRateLimitMax) : CREATE_RATE_LIMIT_MAX;
    if (createCount > createMax) return fail429('建立帳本太頻繁了，請等一分鐘再試', RATE_LIMIT_WINDOW_SEC);
    /* v7.3 全域建房預算改成功驗證後才扣，失敗不燒全天額度 OWASP API4/API6 */
  }

  try {
    /* v8.1 ackOnlyOk：新版前端宣告「合併結果與我送出的相同時，只回確認不回整本帳」，
       省 Neon egress；舊版前端不帶此旗標，行為完全不變（回全量）。 */
    const ackOnlyOk = body.ackOnlyOk === true;
    if (action === 'create') return await createRoom(store, key, parsed, body.state, body.codes, Object.assign({}, options, { ip, ackOnlyOk }));
    if (action === 'pull') return await pullRoom(store, key, parsed, body.sinceVersion);
    if (action === 'rotate') return await rotateRoom(store, key, parsed, body.newCodes, idempotencyKey);
    if (action === 'restore') return await restoreRoom(store, key, parsed, idempotencyKey, body);
    if (action === 'pushConfig' || action === 'pushSubscribe' || action === 'pushUnsubscribe' || action === 'pushNotify' || action === 'pushTest') return await pushAction(store, key, parsed, action, body);
    return await pushRoom(store, key, parsed, body.state, ackOnlyOk);
  } catch (e) {
    return fail(502, '儲存服務暫時無法連線，請稍後再試');
  }
}

/* v7.2b readRecord 結構驗證：損壞回專屬錯誤（code=corrupt_record），絕不當成
   「房間不存在」去覆寫或誤報同步碼錯誤。能驗身分時先驗身分（錯碼仍 401，
   不洩漏房間存在）；連驗證材料都損壞、無法驗身分時才直接回損壞錯誤。 */
const CORRUPT_RECORD_ERROR = '雲端帳本資料損壞，已停止同步且不會覆寫。請先匯出本機備份，並聯絡管理者處理。';
function corruptRecordFail() {
  return fail(500, CORRUPT_RECORD_ERROR, { code: 'corrupt_record' });
}
function isVerifierEntry(e) {
  return !!e && typeof e === 'object' && typeof e.salt === 'string' && !!e.salt &&
    typeof e.verifier === 'string' && !!e.verifier;
}
function recordAuthUsable(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return false;
  if (record.roles && typeof record.roles === 'object' && !Array.isArray(record.roles)) {
    return ['admin', 'member', 'readonly'].some(function (r) { return isVerifierEntry(record.roles[r]); });
  }
  return isVerifierEntry(record); /* 舊 v5 單一 verifier */
}
function validateRecordStructure(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return false;
  if (record.v !== undefined && record.v !== 1 && record.v !== 2) return false;
  if (!Number.isInteger(record.version) || record.version < 1) return false;
  if (!record.state || typeof record.state !== 'object' || Array.isArray(record.state)) return false;
  if (!Array.isArray(record.state.trips)) return false;
  if (!recordAuthUsable(record)) return false;
  if (record.roles !== undefined) {
    if (!record.roles || typeof record.roles !== 'object' || Array.isArray(record.roles)) return false;
    for (const r of ['admin', 'member', 'readonly']) {
      if (record.roles[r] !== undefined && !isVerifierEntry(record.roles[r])) return false;
    }
    if (!isVerifierEntry(record.roles.admin)) return false;
  }
  if (record.prev !== undefined && record.prev !== null) {
    if (typeof record.prev !== 'object' || Array.isArray(record.prev) ||
        !record.prev.state || typeof record.prev.state !== 'object' ||
        !Array.isArray(record.prev.state.trips)) return false;
  }
  if (record.prevList !== undefined) {
    if (!Array.isArray(record.prevList)) return false;
    for (const e of record.prevList) {
      if (!e || typeof e !== 'object' || Array.isArray(e) ||
          !e.state || typeof e.state !== 'object' || !Array.isArray(e.state.trips)) return false;
    }
  }
  if (record.memberQuota !== undefined && record.memberQuota !== null) {
    const q = record.memberQuota;
    if (!q || typeof q !== 'object' || Array.isArray(q) ||
        !Number.isFinite(q.windowStart) || !Number.isFinite(q.newRecords) || !Number.isFinite(q.growthBytes) ||
        q.newRecords < 0 || q.growthBytes < 0 || q.windowStart > Date.now() + 5 * 60 * 1000 || q.newRecords > MEMBER_CUMULATIVE_MAX_NEW_RECORDS || q.growthBytes > MEMBER_CUMULATIVE_MAX_GROWTH_BYTES) return false;
  }
  if (record.idempotency !== undefined) {
    if (!Array.isArray(record.idempotency) || record.idempotency.length > IDEMPOTENCY_KEEP) return false;
    for (const e of record.idempotency) {
      if (!e || typeof e !== 'object' || !['restore','rotate'].includes(e.action) ||
          typeof e.keyHash !== 'string' || typeof e.fingerprint !== 'string') return false;
    }
  }
  if (record.createdAt !== undefined && typeof record.createdAt !== 'number') return false;
  if (record.updatedAt !== undefined && typeof record.updatedAt !== 'number') return false;
  return true;
}
/* 回 { record, corrupt }：record=null 且 corrupt=false 表示房間不存在。 */
async function readRecordInfo(store, key) {
  const raw = await store.get(key);
  if (raw == null) return { record: null, corrupt: false };
  let record;
  try { record = JSON.parse(raw); } catch (e) { return { record: null, corrupt: true }; }
  if (!record || typeof record !== 'object' || Array.isArray(record)) return { record: null, corrupt: true };
  return { record, corrupt: !validateRecordStructure(record) };
}
async function readRecord(store, key) {
  const info = await readRecordInfo(store, key);
  return info.record;
}
/* 載入房間並驗身分：回 { record, role } 或 { error }（401/損壞專屬錯誤）。 */
async function loadRoom(store, key, secret) {
  const info = await readRecordInfo(store, key);
  if (!info.record) {
    if (info.corrupt) { roleOf(null, secret); return { error: corruptRecordFail() }; }
    roleOf(null, secret); /* 時間齊平，不洩漏帳本存在與否 */
    return { error: fail(401, '同步碼錯誤，無法存取這個帳本') };
  }
  if (!recordAuthUsable(info.record)) { roleOf(null, secret); return { error: corruptRecordFail() }; }
  const role = roleOf(info.record, secret);
  if (!role) return { error: fail(401, '同步碼錯誤，無法存取這個帳本') };
  if (info.corrupt) return { error: corruptRecordFail() };
  return { record: info.record, role };
}

function clampFutureTimestamps(state) {
  const limit = Date.now() + 5 * 60 * 1000; // v6.3 未來時間戳夾限，時鐘錯誤不永久勝出
  const now = Date.now();
  function clampObj(o) { if (o && Number(o.createdAt) > limit) o.createdAt = now; if (o && Number(o.updatedAt) > limit) o.updatedAt = now; /* v8.4 createdAt未來夾限 */ if (o && Number(o.deletedAt) > limit) o.deletedAt = now; if (o && Number(o.paidAt) > limit) o.paidAt = now; }
  if (!state || typeof state !== 'object') return state;
  clampObj(state);
  (state.deletedIds || []).forEach(clampObj);
  (state.customCurrencies || []).forEach(clampObj);
  (state.favoriteDestinations || []).forEach(clampObj); /* v6.9 */
  (state.trips || []).forEach(function (t) {
    clampObj(t);
    if (t.fx && typeof t.fx.updatedAt === 'string') { const __ft = Date.parse(t.fx.updatedAt); if (__ft > limit) t.fx.updatedAt = new Date(now).toISOString(); } /* v6.9 */
    ['members','deletedMembers','expenses','topups','settlementPaid'].forEach(function (k) { (t[k] || []).forEach(clampObj); });
  });
  return state;
}
/* v8.1 全量回應預算：push/create 成功時若伺服器最終 state 與客戶端送出的
   正規化結果完全一致（除頂層 updatedAt），客戶端本來就有這本帳，回傳整本
   只是燒 Neon egress（免費 5GB/月）。新版前端帶 ackOnlyOk 才省略 state，
   只回 { ackOnly:true, version, role }；只要有任何差異（遠端有新紀錄、
   時間戳被夾限、未知欄位被剝除）就照舊回全量，不假裝相同。
   依據：HTTP 條件式請求精神（RFC 9110 §13，unchanged 已用 sinceVersion）；
   OWASP API4 回應大小也要有預算。 */
function stateEqualsForAck(a, b) {
  const strip = function (st) { const c = JSON.parse(JSON.stringify(st)); delete c.updatedAt; return JSON.stringify(c); };
  return strip(a) === strip(b);
}
async function createRoom(store, key, parsed, state, codes, options) { options = options || {};
  const existingInfo = await readRecordInfo(store, key);
  if (existingInfo.record || existingInfo.corrupt) {
    const loaded = await loadRoom(store, key, parsed.secret);
    if (loaded.error) return loaded.error; /* 錯碼 401／損壞專屬錯誤，都不覆寫 */
    return fail(409, '這個同步碼的帳本已經建立了，請改用「加入／立即同步」，不要重複建立');
  }
  /* v7.2b 新房無既有身分可驗：便宜檢查已先行，完整驗證在寫入前做 */
  const stateError = validateState(state);
  if (stateError) return fail(400, stateError);
  const parsedCodes = parseRoleCodes(codes, parsed.roomId, parsed.secret);
  if (!parsedCodes) return fail(400, '角色碼格式錯誤：管理人／團員／唯讀碼必須是同一本帳且互不相同');
  const cleanState = normalizeState(clampFutureTimestamps(JSON.parse(JSON.stringify(state))));
  const cleanBytes = Buffer.byteLength(JSON.stringify(cleanState), 'utf8');
  if (cleanBytes > MAX_MERGED_BYTES) return fail(413, '帳本太大了，無法建立同步。紀錄已存本機不會遺失，請先匯出備份再聯絡管理者協助整理。');
  /* v8.1 建房預算順序：驗證與存在檢查都過了才扣預算（v7.3），且預算檢查
     在 scrypt 產生 verifier 之前——舊順序先跑 3 次 scrypt 才查全域預算，
     分散 IP 可繞過全域預算燒 CPU。順序：全域每分鐘（擋爆發）→ 單一 IP
     每日間數/位元組（單一來源先撞自己的額度，燒不掉全域）→ 全域每日
     間數 → 全域每日位元組（總量預算，保護免費儲存）。 */
  try {
    const __gm = Number(options.globalCreateRateLimitMax) > 0 ? Number(options.globalCreateRateLimitMax) : GLOBAL_CREATE_RATE_LIMIT_MAX;
    if (await store.incrExpire('ratelimit:create-global:v1:minute', RATE_LIMIT_WINDOW_SEC) > __gm) return fail429('目前建立帳本的人太多了，請等一分鐘再試', RATE_LIMIT_WINDOW_SEC);
    const __ipHash = sha256Hex(String(options.ip || 'unknown'));
    const __ipDayMax = Number(options.createDailyPerIpMax) > 0 ? Number(options.createDailyPerIpMax) : CREATE_DAILY_PER_IP_MAX;
    if (await store.incrExpire('ratelimit:create-ip:v1:day:' + __ipHash, 86400) > __ipDayMax) return fail429('你今天建立帳本的數量已達上限，請明天再試。已建立的帳本不受影響，紀錄也都還在本機。', 86400);
    const __ipBytesMax = Number(options.createDailyBytesPerIpMax) > 0 ? Number(options.createDailyBytesPerIpMax) : CREATE_DAILY_BYTES_PER_IP_MAX;
    if (await store.incrExpire('ratelimit:create-ip-bytes:v1:day:' + __ipHash, 86400, cleanBytes) > __ipBytesMax) return fail429('你今天建立的帳本總量已達上限，請明天再試。已建立的帳本不受影響，紀錄也都還在本機。', 86400);
    const __gd = Number(options.globalCreateDailyLimitMax) > 0 ? Number(options.globalCreateDailyLimitMax) : GLOBAL_CREATE_DAILY_LIMIT_MAX;
    if (await store.incrExpire('ratelimit:create-global:v1:day', 86400) > __gd) return fail429('今天建立帳本的數量已達上限，請明天再試', 86400);
    const __gb = Number(options.globalCreateDailyBytesMax) > 0 ? Number(options.globalCreateDailyBytesMax) : GLOBAL_CREATE_DAILY_BYTES_MAX;
    if (await store.incrExpire('ratelimit:create-global-bytes:v1:day', 86400, cleanBytes) > __gb) return fail429('今天新建帳本的總量已達上限，請明天再試。已建立的帳本不受影響，紀錄也都還在本機。', 86400);
  } catch (e) { return fail(502, '儲存服務暫時無法連線，請稍後再試'); }
  const roles = {
    admin: makeRoleVerifier(parsedCodes.admin.secret),
    member: makeRoleVerifier(parsedCodes.member.secret),
    readonly: makeRoleVerifier(parsedCodes.readonly.secret),
  };
  const now = Date.now();
  const record = { v: 2, roles, version: 1, state: cleanState, createdAt: now, updatedAt: now };
  const written = await store.cas(key, null, JSON.stringify(record));
  if (!written) {
    const loaded = await loadRoom(store, key, parsed.secret);
    if (loaded.error) return loaded.error;
    return fail(409, '這個同步碼的帳本已經建立了，請改用「加入／立即同步」，不要重複建立');
  }
  if (options.ackOnlyOk && stateEqualsForAck(cleanState, normalizeState(JSON.parse(JSON.stringify(state))))) {
    return { status: 200, body: Object.assign({ ok: true, ackOnly: true, version: 1, role: 'admin' }, tombstoneWarningFields(cleanState)) }; /* v8.1 不回整本帳 */
  }
  return { status: 200, body: Object.assign({ ok: true, state: cleanState, version: 1, role: 'admin' }, tombstoneWarningFields(cleanState)) };
}


/* v8.4 免費網頁推播:訂閱存房間record.pushSubs(上限20,去重),VAPID金鑰只讀環境變數。
   未設定 VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY 時誠實回 configured:false,不假裝推播。
   只推重要新增:pushNotify 每房每日上限30則,內容不含金額明細(隱私)。 */
function vapidConfig() {
  const pub = process.env.VAPID_PUBLIC_KEY || '';
  const priv = process.env.VAPID_PRIVATE_KEY || '';
  const subject = process.env.VAPID_SUBJECT || 'https://family-ledger-six-black.vercel.app/';
  return (pub && priv) ? { publicKey: pub, privateKey: priv, subject } : null;
}
async function resolveVapidConfig(store) { /* v8.5 環境變數優先,沒有就後台自動產生存Neon,不跳後台未設定 */
  const envCfg = vapidConfig(); if (envCfg) return envCfg;
  if (store && typeof store.ensureVapidConfig === 'function') {
    try { return await store.ensureVapidConfig(); } catch (e) { return null; }
  }
  return null;
}
function validPushEndpoint(endpoint){ /* v8.5 SSRF:只允許主流推播服務 */
  try{const u=new URL(endpoint); if(u.protocol!=='https:')return false; const h=u.hostname.toLowerCase();
    return h==='fcm.googleapis.com'||h==='updates.push.services.mozilla.com'||h==='web.push.apple.com'||h.endsWith('.notify.windows.com');}catch(e){return false;}
}
function validPushKeys(keys){ return keys&&/^[A-Za-z0-9_-]{80,120}$/.test(String(keys.p256dh||''))&&/^[A-Za-z0-9_-]{16,40}$/.test(String(keys.auth||'')); } /* v8.5 金鑰格式,不截斷接受 */
async function pushAction(store, key, parsed, action, body) {
  const loaded = await loadRoom(store, key, parsed.secret);
  if (loaded.error) return loaded.error;
  const record = loaded.record, role = loaded.role;
  const cfg = await resolveVapidConfig(store); /* v8.5 自動設定 */
  if (action === 'pushConfig') {
    return { status: 200, body: { ok: true, configured: !!cfg, publicKey: cfg ? cfg.publicKey : null, role } };
  }
  if (role === 'readonly' && action !== 'pushUnsubscribe') return fail(403, '唯讀權限不能設定推播', { role }); /* v9.0 唯讀可退訂自己裝置(降權後不卡死),訂閱/推播仍擋 */
  if (action === 'pushSubscribe') {
    if (!cfg) return { status: 200, body: { ok: true, configured: false, subscribed: false, note: '推播後台尚未設定，未存訂閱', role } }; /* v8.5 */
    const sub = body && body.subscription;
    if (!sub || typeof sub.endpoint !== 'string' || sub.endpoint.length > 2000 || !validPushEndpoint(sub.endpoint) || !validPushKeys(sub.keys)) {
      return fail(400, '推播訂閱格式異常，請重新開啟推播');
    }
    for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
      const cur = attempt === 0 ? { record, role } : await loadRoom(store, key, parsed.secret);
      if (cur.error) return cur.error;
      const rec = cur.record;
      const subs = Array.isArray(rec.pushSubs) ? rec.pushSubs.slice() : [];
      const hash = sha256Hex(sub.endpoint);
      const clean = { endpoint: sub.endpoint, keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) }, hash, at: Date.now() };
      const idx = subs.findIndex(function (x) { return x && x.hash === hash; });
      const __oldSub = idx >= 0 ? subs[idx] : null;
      if (__oldSub && __oldSub.keys && __oldSub.keys.p256dh === clean.keys.p256dh && __oldSub.keys.auth === clean.keys.auth) return { status: 200, body: { ok: true, configured: !!cfg, subscribed: true, count: subs.length, role } }; /* v9.2 同裝置同金鑰重訂閱無操作,不 bump 版本;金鑰變了照常更新 */
      if (idx >= 0) subs[idx] = clean; else { if (subs.length >= 20) return fail(429, '推播裝置已達上限，請先在舊裝置關閉推播'); subs.push(clean); } /* v8.5 不擠掉他人 */
      const next = Object.assign({}, rec, { version: (Number(rec.version) || 0) + 1, updatedAt: Date.now(), pushSubs: subs });
      fitRecordBytes(next);
      if (await store.cas(key, rec.version, JSON.stringify(next))) {
        return { status: 200, body: { ok: true, configured: !!cfg, subscribed: true, count: next.pushSubs.length, role } };
      }
    }
    return fail(409, '同步衝突，請再試一次開啟推播');
  }
  if (action === 'pushUnsubscribe') { /* v8.5 退訂 */
    const ep = body && body.endpoint;
    if (typeof ep !== 'string' || !ep || ep.length > 2000) return fail(400, '退訂格式異常'); /* v8.8 endpoint長度上限與訂閱一致 */
    for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
      const cur = attempt === 0 ? { record, role } : await loadRoom(store, key, parsed.secret);
      if (cur.error) return cur.error;
      const rec = cur.record; const hash = sha256Hex(ep);
      const __beforeSubs = Array.isArray(rec.pushSubs) ? rec.pushSubs : [];
      const subs = __beforeSubs.filter(function(x){return x&&x.hash!==hash;});
      const __removed = subs.length !== __beforeSubs.length; /* v8.8 後台原本有無訂閱誠實回報 */
      if (!__removed) return { status: 200, body: { ok: true, unsubscribed: true, removed: false, count: subs.length, role } }; /* v9.2 無此訂閱的退訂是無操作,不 bump 版本害全團重拉帳本 */
      const next = Object.assign({}, rec, { version: (Number(rec.version)||0)+1, updatedAt: Date.now(), pushSubs: subs });
      fitRecordBytes(next);
      if (await store.cas(key, rec.version, JSON.stringify(next))) return { status: 200, body: { ok: true, unsubscribed: true, removed: __removed, count: subs.length, role } }; /* v8.8 */
    }
    return fail(409, '同步衝突，請再試一次關閉推播');
  }
  /* pushNotify v8.5 每房每日30則+10秒冷卻,平行送出,失效訂閱清除 */
  if (!cfg) return { status: 200, body: { ok: true, configured: false, sent: 0, retryAfterSec: 3600, note: '推播後台尚未設定，未送出' } }; /* v9.2 未設定一小時後再試,不燒待辦上限 */
  const subsAll = Array.isArray(record.pushSubs) ? record.pushSubs : [];
  const __testEp = (action === 'pushTest' && body && typeof body.endpoint === 'string' && body.endpoint.length <= 2000 && validPushEndpoint(body.endpoint)) ? sha256Hex(body.endpoint) : null; /* v9.8 測試推播只送自己這台,驗證開啟是否真的通 */
  if (action === 'pushTest' && !__testEp) return fail(400, '測試推播格式異常，請先開啟推播');
  if (action === 'pushTest' && !subsAll.some(function(x){return x&&x.hash===__testEp;})) return { status: 200, body: { ok: true, configured: true, sent: 0, notSubscribed: true, note: '這台裝置尚未完成推播訂閱，請先點開啟推播通知' } };
  const __excl = (body && typeof body.excludeEndpoint === 'string' && body.excludeEndpoint.length <= 2000 && validPushEndpoint(body.excludeEndpoint)) ? sha256Hex(body.excludeEndpoint) : null; /* v8.9 記帳者自己裝置不收自己推播,endpoint有界且只認推播服務網域 */
  const subs0 = __testEp ? subsAll.filter(function (x) { return x && x.hash === __testEp; }) : (__excl ? subsAll.filter(function (x) { return x && x.hash !== __excl; }) : subsAll);
  if (!subs0.length) return { status: 200, body: { ok: true, configured: true, sent: 0, excludedSelf: !!(__excl && subsAll.length), noRecipients: !subsAll.length } }; /* v9.2 無任何訂閱是終局,前端待辦不空轉;只剩自己不耗配額/冷卻 */
  const today = new Date().toISOString().slice(0,10); const nowMs = Date.now();
  const quota = (record.pushQuota && record.pushQuota.day === today) ? record.pushQuota : { day: today, count: 0, lastAt: 0 };
  if (quota.count >= 30) return { status: 200, body: { ok: true, configured: true, sent: 0, quotaExceeded: true, retryAfterSec: Math.max(60, Math.ceil((Date.parse(today + 'T00:00:00Z') + 86400000 - nowMs) / 1000)), note: '今日推播已達上限30則' } }; /* v9.2 告訴前端等跨日補推,不燒重試上限 */
  if (nowMs - (Number(quota.lastAt)||0) < 10000) return { status: 200, body: { ok: true, configured: true, sent: 0, cooldown: true, retryAfterSec: Math.max(1, Math.ceil((10000 - (nowMs - (Number(quota.lastAt)||0))) / 1000)), note: '推播冷卻中，合併不洗版' } }; /* v9.2 冷卻等待秒數誠實給前端 */
  let webpush;
  try { webpush = require('web-push'); } catch (e) { return { status: 200, body: { ok: true, configured: false, sent: 0, note: '推播元件未安裝' } }; }
  let claimed = null;
  for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS && !claimed; attempt++) {
    const cur = attempt === 0 ? { record, role } : await loadRoom(store, key, parsed.secret);
    if (cur.error) return cur.error;
    const rec = cur.record;
    const q = (rec.pushQuota && rec.pushQuota.day === today) ? rec.pushQuota : { day: today, count: 0, lastAt: 0 };
    if (q.count >= 30) return { status: 200, body: { ok: true, configured: true, sent: 0, quotaExceeded: true, retryAfterSec: Math.max(60, Math.ceil((Date.parse(today + 'T00:00:00Z') + 86400000 - nowMs) / 1000)) } }; if (nowMs - (Number(q.lastAt)||0) < 10000) return { status: 200, body: { ok: true, configured: true, sent: 0, cooldown: true, retryAfterSec: Math.max(1, Math.ceil((10000 - (nowMs - (Number(q.lastAt)||0))) / 1000)) } }; /* v9.2 併發下配額/冷卻也給等待秒數 */
    const next = Object.assign({}, rec, { version: (Number(rec.version)||0)+1, updatedAt: nowMs, pushQuota: { day: today, count: q.count+1, lastAt: nowMs } });
    fitRecordBytes(next);
    if (await store.cas(key, rec.version, JSON.stringify(next))) claimed = next;
  }
  if (!claimed) return fail(409, '同步衝突，推播未送出');
  webpush.setVapidDetails(cfg.subject, cfg.publicKey, cfg.privateKey);
  const payload = JSON.stringify(__testEp ? { title: '旅遊分帳測試推播', body: '收到這則代表推播已通。團員新增消費時會這樣通知你。', url: '/', tag: 'ledger-test' } : { title: '旅遊分帳', body: '團員新增了一筆消費，點開查看', url: '/', tag: 'ledger-new' });
  const subs = (Array.isArray(claimed.pushSubs) ? claimed.pushSubs : []).filter(function (x) { return __testEp ? (x && x.hash === __testEp) : (!__excl || (x && x.hash !== __excl)); }); /* v8.9 送出當下再排除自己;v9.8 測試只送自己 */
  const results = await Promise.all(subs.map(async function(sub){
    try { await webpush.sendNotification({ endpoint: sub.endpoint, keys: sub.keys }, payload, { TTL: 3600, timeout: 5000 }); return { sub, ok: true }; }
    catch (e) { return { sub, ok: false, status: e && e.statusCode }; }
  }));
  const sent = results.filter(function(r){return r.ok;}).length;
  const dead = results.filter(function(r){return r.status===404||r.status===410;}).map(function(r){return r.sub.hash;});
  if (dead.length || (sent === 0 && results.length > 0)) { /* v9.2 失效清理+全失敗退配額合併一次寫入,只 bump 一次版本不害全團重拉兩次;只退自己 claim 的那一格 */
    try { const cur = await loadRoom(store, key, parsed.secret);
      if (!cur.error) { const rec = cur.record; const q = rec.pushQuota;
        const next = Object.assign({}, rec, { version: (Number(rec.version)||0)+1, updatedAt: Date.now() });
        if (dead.length) next.pushSubs = (rec.pushSubs||[]).filter(function(x){return dead.indexOf(x.hash)===-1;});
        if (sent === 0 && results.length > 0 && q && q.day === today && q.lastAt === nowMs && q.count > 0) next.pushQuota = { day: today, count: q.count-1, lastAt: 0 };
        fitRecordBytes(next); await store.cas(key, rec.version, JSON.stringify(next)); }
    } catch(e){}
  }
  return { status: 200, body: { ok: true, configured: true, sent, failed: results.length - sent } }; /* v9.0 推播成敗誠實回報 */
}

async function pullRoom(store, key, parsed, sinceVersion) {
  /* v7.6 版本先查：sinceVersion 相符且驗證通過，只回 unchanged，不讀整本帳。
     錯碼/不存在同樣 401（roleOf 固定三次驗證）；meta 損壞退回完整路徑處理。 */
  if (Number.isInteger(sinceVersion) && sinceVersion >= 1 && store && typeof store.getMeta === 'function') {
    let meta = null;
    /* v8.2 查詢失敗（連線/DB 錯誤）回 502 讓前端稍後重試，不誤報 401 同步碼錯誤；
       查無此房 meta=null 才走下方 401，兩者分清楚。 */
    try { meta = await store.getMeta(key); } catch (e) { return fail(502, '儲存服務暫時無法連線，請稍後再試'); }
    if (meta && !meta.corrupt && Number.isInteger(meta.version)) {
      if (!recordAuthUsable(meta)) { roleOf(null, parsed.secret); return corruptRecordFail(); }
      const metaRole = roleOf(meta, parsed.secret);
      if (!metaRole) return fail(401, '同步碼錯誤，無法存取這個帳本');
      if (meta.version === sinceVersion) {
        return { status: 200, body: Object.assign({ ok: true, unchanged: true, version: meta.version, role: metaRole }, tombstoneWarningFields(meta)) };
      }
    } else if (!meta) {
      roleOf(null, parsed.secret);
      return fail(401, '同步碼錯誤，無法存取這個帳本');
    }
  }
  const loaded = await loadRoom(store, key, parsed.secret);
  if (loaded.error) return loaded.error;
  const record = loaded.record;
  const role = loaded.role;
  /* v5.4 輪詢省流量：版本未變只回 unchanged，不重傳整本帳 */
  if (Number.isInteger(sinceVersion) && sinceVersion === record.version) {
    return { status: 200, body: Object.assign({ ok: true, unchanged: true, version: record.version, role }, tombstoneWarningFields(record.state)) };
  }
  let __pullState = record.state;
  if (role === 'readonly' && __pullState && Array.isArray(__pullState.deletedIds)) { __pullState = JSON.parse(JSON.stringify(__pullState)); __pullState.deletedIds.forEach(function(d){ delete d.snapshot; }); } /* v8.5 唯讀不看刪除快照內容 */
  const body = Object.assign({ ok: true, state: __pullState, version: record.version, role }, tombstoneWarningFields(record.state));
  if (role === 'admin') Object.assign(body, prevInfoFields(record)); /* v7.9 含快照指紋 */
  return { status: 200, body };
}

function countRecords(state) {
  let n = 0;
  ((state && state.trips) || []).forEach(function (t) {
    n += (t.expenses || []).length + (t.topups || []).length;
  });
  return n;
}
/* v6.7 管理人回復上一版雲端快照（與目前版互換，再按一次可換回） */
async function restoreRoom(store, key, parsed, idempotencyKey, body) {
  const __fp = sha256Hex('restore:' + String((body && body.expectedVersion) || '') + ':' + String((body && body.prevAt) || '') + ':' + String((body && body.prevFingerprint) || '')); /* v7.5/v7.9 指紋納入意圖參數 */
  for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
    const loaded = await loadRoom(store, key, parsed.secret);
    if (loaded.error) return loaded.error;
    const record = loaded.record;
    const role = loaded.role;
    if (role !== 'admin') return fail(403, '只有管理人可以回復上一版雲端備份。', { role });
    /* v7.5 冪等：同一回復意圖重試（回應遺失）直接回目前版，不再往回回復一代 */
    if (idempotencyKey && idempotencyKeyEntry(record, 'restore', idempotencyKey) && !idempotencyEntry(record, 'restore', idempotencyKey, __fp)) {
      return fail(409, '冪等鍵已用於不同的回復操作，請重新整理後再試。', { code: 'idempotency_key_reused' });
    }
    if (idempotencyKey && idempotencyEntry(record, 'restore', idempotencyKey, __fp)) {
      const b = Object.assign({ ok: true, state: record.state, version: record.version, role, restored: true, idempotentReplay: true }, tombstoneWarningFields(record.state));
      Object.assign(b, prevInfoFields(record)); /* v7.9 */
      return { status: 200, body: b };
    }
    if (!record.prev || !record.prev.state) return fail(409, '目前沒有可回復的上一版雲端備份');
    /* v7.9 快照指紋核對：確認後快照被換代就擋下，請重新確認，不回復錯代（舊版客戶端未帶指紋相容放行） */
    if (body && body.prevFingerprint && body.prevFingerprint !== snapshotFingerprint(record.prev)) return fail(409, '雲端快照已更新（剛有人同步產生新一代備份），為避免回復錯代已擋下。請重新整理確認後再回復。', { code: 'snapshot_changed' });
    if (body && body.prevAt && Number(body.prevAt) !== Number(record.prev.at || 0)) return fail(409, '雲端快照已更新（剛有人同步產生新一代備份），為避免回復錯代已擋下。請重新整理確認後再回復。', { code: 'snapshot_changed' });
    const restored = normalizeState(JSON.parse(JSON.stringify(record.prev.state)));
    if (validateState(restored)) return fail(409, '上一版雲端備份格式異常，無法回復，請匯出目前帳本後聯絡管理者'); /* v6.9 */
    let __maxAt = Date.now();
    (function scan(o) { if (!o || typeof o !== 'object') return; if (typeof o.updatedAt === 'number' && o.updatedAt > __maxAt) __maxAt = o.updatedAt; Object.values(o).forEach(scan); })(record.state);
    const __now = __maxAt + 1; /* v7.4 回復時間權威，未來時間戳不復活 */
    /* v7.1 回復權威化：所有集合時間提升；快照後才新增的 id 補墓碑，舊裝置推回不復活 */
    const __restoredIds = collectStateIds(restored);
    (restored.trips || []).forEach(function (t) {
      t.updatedAt = __now;
      ['members','deletedMembers','expenses','topups','settlementPaid'].forEach(function (k) {
        (t[k] || []).forEach(function (r) { r.updatedAt = __now; });
      });
    });
    (restored.customCurrencies || []).forEach(function (c) { c.updatedAt = __now; });
    (restored.favoriteDestinations || []).forEach(function (d) { d.updatedAt = __now; });
    const __currentIds = collectStateIds(record.state);
    const __extraTomb = [];
    __currentIds.forEach(function (kind, id) {
      if (!__restoredIds.has(id)) __extraTomb.push({ id, kind, updatedAt: __now });
    });
    restored.deletedIds = (restored.deletedIds || [])
      .filter(function (d) { return !__restoredIds.has(d.id); }) /* v6.9 舊裝置墓碑不推翻回復 */
      .map(function (d) { return Object.assign({}, d, { updatedAt: __now }); })
      .concat(__extraTomb);
    restored.updatedAt = __now;
    if (restored.deletedIds.length > MAX_DELETED_IDS) restored.deletedIds = restored.deletedIds.slice(-MAX_DELETED_IDS); /* v7.4 墓碑不超限磚化 */
    if (validateState(restored)) return fail(409, '回復後帳本格式異常，無法回復，請匯出目前帳本後聯絡管理者');
    const __swap = { state: record.state, at: __now, reason: 'restore-swap' };
    /* v7.0 回復逐代往回走；v7.1 保留改時間制（最近3代＋7天內最早一代） */
    const __rest = Array.isArray(record.prevList) ? record.prevList.slice(1) : [];
    const __prevList = retainPrevList(__rest.concat([__swap]), __now);
    const next = Object.assign({}, record, {
      version: (Number(record.version) || 0) + 1,
      state: restored,
      prev: __prevList[0] || __swap,
      prevList: __prevList,
      updatedAt: __now,
      idempotency: idempotencyKey ? withIdempotency(record, 'restore', idempotencyKey, __fp, (Number(record.version) || 0) + 1) : record.idempotency,
    });
    fitRecordBytes(next); const written = await store.cas(key, record.version, JSON.stringify(next)); /* v7.3 */
    if (written) return { status: 200, body: Object.assign({ ok: true, state: next.state, version: next.version, role, restored: true }, prevInfoFields(next), tombstoneWarningFields(next.state)) }; /* v7.9 */
  }
  return fail(409, '剛好有人同時在同步，請再試一次回復');
}

async function pushRoom(store, key, parsed, incomingState, ackOnlyOk) { /* v8.1 ackOnlyOk 見 stateEqualsForAck */
  for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
    const loaded = await loadRoom(store, key, parsed.secret);
    if (loaded.error) return loaded.error;
    const record = loaded.record;
    const role = loaded.role;
    if (role === 'readonly') {
      return fail(403, '唯讀權限：你只能看這本帳，不能修改或上傳。需要記帳請向管理人要團員邀請。', { role });
    }
    /* v7.2b 身分驗證後才做完整 schema 驗證（未驗證前只有便宜檢查） */
    const incomingError = validateState(incomingState); /* v8.3 新送入仍嚴格驗證，修復只用於合併舊雲端 */
    const __incomingClean = normalizeState(clampFutureTimestamps(JSON.parse(JSON.stringify(incomingState))));
    if (incomingError) return fail(400, incomingError);
    let merged = mergeLedger(record.state, __incomingClean);
    /* v8.3 P0：合併不合格先自動瘦身修復（重複id/缺失成員/墓碑標記累積），
       不叫使用者刪紀錄；修復後仍不合格才回具體原因，不再一律誤報超過上限。 */
    if (validateState(merged) || Buffer.byteLength(JSON.stringify(merged), 'utf8') > MAX_MERGED_BYTES) {
      merged = repairStateForSync(merged, { maxDeletedIds: MAX_DELETED_IDS, maxBytes: MAX_MERGED_BYTES });
    }
    const mergedError = validateState(merged);
    if (mergedError) return fail(413, '同步暫時無法完成（' + mergedError + '）。紀錄已存本機不會遺失，系統會在下次開啟自動重試；請先匯出備份，若持續發生請聯絡管理者。', { code: 'merged_repair_failed' });
    if (Buffer.byteLength(JSON.stringify(merged), 'utf8') > MAX_MERGED_BYTES) {
      return fail(413, '帳本太大了，無法再同步。紀錄已存本機不會遺失，請先匯出備份再聯絡管理者協助整理。', { code: 'merged_too_large' });
    }
    const __stripUpd = function (st) { const c = JSON.parse(JSON.stringify(st)); delete c.updatedAt; return JSON.stringify(c); }; /* v7.0 只跳 updatedAt 不算變更 */
    if (__stripUpd(merged) === __stripUpd(normalizeState(JSON.parse(JSON.stringify(record.state))))) {
      /* v6.9 無變更不寫入不遞增版本；v8.1 新版前端不回整本帳（它本來就有） */
      if (ackOnlyOk) return { status: 200, body: Object.assign({ ok: true, unchanged: true, ackOnly: true, version: record.version, role }, tombstoneWarningFields(record.state)) };
      return { status: 200, body: Object.assign({ ok: true, unchanged: true, state: record.state, version: record.version, role }, tombstoneWarningFields(record.state)) };
    }
    /* v7.1 團員新增配額：單次新增筆數/成長位元組上限，防灌爆；管理人不受限 */
    let __memberQuotaNext = null;
    if (role === 'member') {
      const __beforeAllIds = collectStateIds(record.state);
      let __newCount = 0;
      collectStateIds(merged).forEach(function (kind, id) { if (!__beforeAllIds.has(id)) __newCount++; });
      const __growth = Buffer.byteLength(JSON.stringify(merged), 'utf8') - Buffer.byteLength(JSON.stringify(record.state), 'utf8');
      if (__newCount > MEMBER_PUSH_MAX_NEW_RECORDS || __growth > MEMBER_PUSH_MAX_GROWTH_BYTES) {
        return fail(403, '這次新增的紀錄太多了（一次最多新增 ' + MEMBER_PUSH_MAX_NEW_RECORDS + ' 筆）。請分批同步：先同步一部分，再繼續記；大量匯入請請管理人操作。', { role });
      }
      /* v7.5 累計配額：分批也不能在 24h 內灌爆；配額存房間紀錄、CAS 同步更新，
         換 IP/裝置不能繞。只計新增筆數與正成長位元組，編輯刪除不扣。 */
      const __nowQ = Date.now();
      const __q = (record.memberQuota && __nowQ - Number(record.memberQuota.windowStart) < MEMBER_CUMULATIVE_WINDOW_MS)
        ? record.memberQuota : { windowStart: __nowQ, newRecords: 0, growthBytes: 0 };
      /* v7.5 gross計量：新墓碑計筆數，縮小其他欄位不能抵銷新增成長 */
      const __beforeTombIds = new Set(((record.state && record.state.deletedIds) || []).map(function (d) { return d.id; }));
      const __newTomb = (merged.deletedIds || []).filter(function (d) { return !__beforeTombIds.has(d.id); }).length;
      const __beforeLen = new Map();
      ((record.state && record.state.trips) || []).forEach(function (t) { (t.expenses||[]).concat(t.topups||[]).forEach(function (r) { __beforeLen.set(r.id, Buffer.byteLength(JSON.stringify(r), 'utf8')); }); });
      let __gross = 0;
      (merged.trips || []).forEach(function (t) { (t.expenses||[]).concat(t.topups||[]).forEach(function (r) {
        const len = Buffer.byteLength(JSON.stringify(r), 'utf8');
        __gross += __beforeLen.has(r.id) ? Math.max(0, len - __beforeLen.get(r.id)) : len;
      }); });
      const __addCount = __newCount + __newTomb;
      const __addBytes = Math.max(0, __growth, __gross);
      if (__q.newRecords + __addCount > MEMBER_CUMULATIVE_MAX_NEW_RECORDS ||
          __q.growthBytes + __addBytes > MEMBER_CUMULATIVE_MAX_GROWTH_BYTES) {
        return fail429('團員累計新增已達上限（24 小時最多 ' + MEMBER_CUMULATIVE_MAX_NEW_RECORDS + ' 筆，全團共用）。紀錄已存本機不會遺失，可於 ' + new Date(__q.windowStart + MEMBER_CUMULATIVE_WINDOW_MS).toISOString() + ' 後再同步，或請管理人同步。', retryAfterUntil(__q.windowStart + MEMBER_CUMULATIVE_WINDOW_MS), { role, code: 'member_quota_exceeded', resetAt: __q.windowStart + MEMBER_CUMULATIVE_WINDOW_MS, remaining: Math.max(0, MEMBER_CUMULATIVE_MAX_NEW_RECORDS - __q.newRecords) });
      }
      __memberQuotaNext = { windowStart: __q.windowStart, newRecords: __q.newRecords + __addCount, growthBytes: __q.growthBytes + __addBytes, snapshots: Number(__q.snapshots) || 0 };
    }
    const beforeCount = countRecords(record.state);
    const afterCount = countRecords(merged);
    /* v6.9 以 ID 差集判定刪除，新增不能抵銷等量替換 */
    const __beforeIds = new Set(), __afterIds = new Set();
    ((record.state && record.state.trips) || []).forEach(function (t) { (t.expenses||[]).concat(t.topups||[]).forEach(function (r) { __beforeIds.add(r.id); }); });
    (merged.trips || []).forEach(function (t) { (t.expenses||[]).concat(t.topups||[]).forEach(function (r) { __afterIds.add(r.id); }); });
    let deletedRecordCount = 0;
    __beforeIds.forEach(function (id) { if (!__afterIds.has(id)) deletedRecordCount++; });
    const __beforeTomb = new Set(((record.state && record.state.deletedIds) || []).map(function (d) { return d.id; }));
    const newTombCount = (merged.deletedIds || []).filter(function (d) { return !__beforeTomb.has(d.id); }).length;
    const beforeTrips = ((record.state && record.state.trips) || []).length;
    const afterTrips = (merged.trips || []).length;
    /* v6.7 團員不能一次刪掉大半帳本；大量刪除請管理人操作 */
    /* v6.8 團員分批刪也擋：單次刪超過 10 筆或兩成、或刪到全空，請管理人 */
    if (role === 'member' && newTombCount > 20) { /* v7.0 假墓碑累積收緊 */
      return fail(403, '一次新增太多刪除紀錄了。大量刪除請請管理人操作，避免誤刪全團帳本。', { role }); /* v6.9 假墓碑灌滿防護 */
    }
    if (role === 'member' && beforeCount > 0 && deletedRecordCount > 0 &&
        (afterCount === 0 || deletedRecordCount > 10 || (beforeCount >= 50 && deletedRecordCount >= beforeCount * 0.2))) {
      return fail(403, '一次刪除太多紀錄了。大量刪除或匯入取代請請管理人操作，避免誤刪全團帳本。', { role });
    }
    if (role === 'member' && Buffer.byteLength(JSON.stringify(merged.deletedIds || []), 'utf8') > 380000) {
      return fail(403, '刪除紀錄累積太多了。請請管理人匯出備份後處理，避免帳本被刪除紀錄佔滿。', { role }); /* v7.0 墓碑總量預算 10% */
    }
    if (role === 'member' && beforeTrips > 0 && afterTrips === 0) {
      return fail(403, '團員不能清空全部行程。請請管理人操作，避免誤刪全團帳本。', { role });
    }
    const next = Object.assign({}, record, {
      v: record.roles ? 2 : 1,
      version: (Number(record.version) || 0) + 1,
      state: merged,
      createdAt: record.createdAt || Date.now(),
      updatedAt: Date.now(),
      memberQuota: __memberQuotaNext || record.memberQuota || null,
    });
    /* v7.0 快照觸發改全欄位比對：既有行程/紀錄/成員任一欄位有變（除 updatedAt）即留快照，不逐欄列舉 */
    let memberEditedExisting = false;
    const __noUpd = function (o) { const c = Object.assign({}, o); delete c.updatedAt; return JSON.stringify(c); };
    const __beforeRec = new Map(), __beforeTrip = new Map();
    ((record.state && record.state.trips) || []).forEach(function (t) {
      __beforeTrip.set(t.id, t);
      (t.expenses || []).concat(t.topups || []).forEach(function (e) { __beforeRec.set(e.id, e); });
    });
    (merged.trips || []).forEach(function (t) {
      const bt = __beforeTrip.get(t.id);
      if (bt) {
        const __tripFields = ['name','destination','startDate','endDate','theme','fx','budget','settlementPaid'];
        for (const f of __tripFields) if (JSON.stringify(bt[f] ?? null) !== JSON.stringify(t[f] ?? null)) memberEditedExisting = true;
        const __bm = new Map((bt.members||[]).concat(bt.deletedMembers||[]).map(function(m){return [m.id,m];}));
        (t.members||[]).concat(t.deletedMembers||[]).forEach(function(m){ const b=__bm.get(m.id); if (b && __noUpd(b)!==__noUpd(m)) memberEditedExisting=true; });
        if ((bt.members || []).length > (t.members || []).length) memberEditedExisting = true;
      }
      (t.expenses || []).concat(t.topups || []).forEach(function (e) {
        const b = __beforeRec.get(e.id);
        if (b && __noUpd(b) !== __noUpd(e)) memberEditedExisting = true;
      });
    });
    if (JSON.stringify((record.state||{}).customCurrencies||[]) !== JSON.stringify(merged.customCurrencies||[]) ||
        JSON.stringify((record.state||{}).favoriteDestinations||[]) !== JSON.stringify(merged.favoriteDestinations||[])) memberEditedExisting = true;
    const destructive = deletedRecordCount > 0 || afterTrips < beforeTrips || memberEditedExisting || newTombCount > 0;
    if (role === 'member' && destructive && __memberQuotaNext) {
      __memberQuotaNext.snapshots = (Number(__memberQuotaNext.snapshots) || 0) + 1; /* v7.5 快照放大配額 */
      if (__memberQuotaNext.snapshots > 50) {
        return fail429('團員今天觸發雲端備份快照次數已達上限（50 次/24 小時）。紀錄已存本機，請稍後再同步或請管理人操作。', retryAfterUntil(__memberQuotaNext.windowStart + MEMBER_CUMULATIVE_WINDOW_MS), { role, code: 'member_snapshot_quota_exceeded', resetAt: __memberQuotaNext.windowStart + MEMBER_CUMULATIVE_WINDOW_MS });
      }
      next.memberQuota = __memberQuotaNext;
    }
    if (destructive) {
      /* v6.9 快照多代保留 3 代，連續破壞不覆寫原版；大帳本也存，不靜默跳過 */
      const snap = { state: record.state, at: Date.now(), reason: memberEditedExisting ? 'before-edit' : 'before-delete' };
      const prevList = retainPrevList([snap].concat(Array.isArray(record.prevList) ? record.prevList : (record.prev ? [record.prev] : [])), snap.at); /* v7.1 時間制保留 */
      next.prevList = prevList;
      next.prev = prevList[0];
    }
    fitRecordBytes(next); const written = await store.cas(key, record.version, JSON.stringify(next)); /* v7.3 */
    if (written) {
      /* v8.1 合併結果與客戶端送出的完全一致（遠端無新東西）只回確認；
         有差異照舊回全量，客戶端以伺服器合併結果為準，不假裝相同。 */
      if (ackOnlyOk && stateEqualsForAck(merged, __incomingClean)) {
        const ackBody = Object.assign({ ok: true, ackOnly: true, version: next.version, role }, tombstoneWarningFields(merged));
        if (role === 'admin') Object.assign(ackBody, prevInfoFields(next));
        return { status: 200, body: ackBody };
      }
      const body = Object.assign({ ok: true, state: merged, version: next.version, role }, tombstoneWarningFields(merged));
      if (role === 'admin') Object.assign(body, prevInfoFields(next)); /* v7.9 */
      return { status: 200, body };
    }
    /* CAS 衝突：別人剛寫入，重讀、重合併、再試 */
  }
  return fail(409, '剛好有人同時在同步，請再按一次「立即同步」');
}

/* 管理人換碼：舊管理人/團員/唯讀邀請立即失效，雲端帳本資料原封不動。 */
async function rotateRoom(store, key, parsed, newCodes, idempotencyKey) {
  const parsedCodes = parseRoleCodes(newCodes, parsed.roomId, null);
  if (!parsedCodes) return fail(400, '新角色碼格式錯誤：必須是同一本帳且互不相同');
  const __fp = sha256Hex([parsedCodes.admin.secret, parsedCodes.member.secret, parsedCodes.readonly.secret].join(':')); /* v7.5 只存指紋雜湊，不存碼 */
  for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
    const loaded = await loadRoom(store, key, parsed.secret);
    if (loaded.error) {
      /* v7.5 冪等重試：已換碼但回應遺失，舊碼 401；新管理人碼正確且冪等鍵＋指紋相符就回成功，不重複換碼 */
      if (idempotencyKey && loaded.error.status === 401) {
        const info = await readRecordInfo(store, key);
        if (info.record && !info.corrupt && roleOf(info.record, parsedCodes.admin.secret) === 'admin' &&
            idempotencyEntry(info.record, 'rotate', idempotencyKey, __fp)) {
          return { status: 200, body: { ok: true, state: info.record.state, version: info.record.version, role: 'admin', rotated: true, idempotentReplay: true } };
        }
      }
      return loaded.error;
    }
    const record = loaded.record;
    const role = loaded.role;
    if (role !== 'admin') {
      return fail(403, '只有管理人可以換同步碼或撤銷邀請。', { role });
    }
    if (idempotencyKey && idempotencyKeyEntry(record, 'rotate', idempotencyKey) && !idempotencyEntry(record, 'rotate', idempotencyKey, __fp)) {
      return fail(409, '冪等鍵已用於不同的換碼操作，請重新整理後再試。', { code: 'idempotency_key_reused' });
    }
    if (idempotencyKey && idempotencyEntry(record, 'rotate', idempotencyKey, __fp)) {
      return { status: 200, body: { ok: true, state: record.state, version: record.version, role: 'admin', rotated: true, idempotentReplay: true } };
    }
    for (const __r of ['admin','member','readonly']) {
      if (roleOf(record, parsedCodes[__r].secret)) return fail(400, '新同步碼不能重用舊碼，請重新產生全新三組碼'); /* v6.9 撤銷不被抵銷 */
    }
    const next = {
      v: 2,
      roles: {
        admin: makeRoleVerifier(parsedCodes.admin.secret),
        member: makeRoleVerifier(parsedCodes.member.secret),
        readonly: makeRoleVerifier(parsedCodes.readonly.secret),
      },
      version: (Number(record.version) || 0) + 1,
      state: record.state,
      prev: record.prev || null,
      prevList: record.prevList || (record.prev ? [record.prev] : []),
      createdAt: record.createdAt || Date.now(),
      updatedAt: Date.now(),
      memberQuota: record.memberQuota || null,
      pushSubs: [], /* v8.8 換碼撤銷舊團員推播訂閱,被撤銷裝置不再收到通知,重新加入後再開 */
      pushQuota: null,
      idempotency: idempotencyKey ? withIdempotency(record, 'rotate', idempotencyKey, __fp, (Number(record.version) || 0) + 1) : record.idempotency,
    };
    fitRecordBytes(next); const written = await store.cas(key, record.version, JSON.stringify(next)); /* v7.3 */
    if (written) { if (store && typeof store.deleteLineBindings === 'function') { try { await store.deleteLineBindings(key); } catch(e){} } /* v8.5 換碼同步撤銷LINE綁定 */ return { status: 200, body: { ok: true, state: next.state, version: next.version, role: 'admin', rotated: true } }; }
  }
  return fail(409, '剛好有人同時在同步，請再試一次換碼');
}

/* ---------- Vercel handler ---------- */
function clientIp(req) {
  const headers = (req && req.headers) || {};
  /* v6.7 優先平台可信 header，不先信任用戶端可偽造的 x-forwarded-for */
  if (typeof headers['x-real-ip'] === 'string' && headers['x-real-ip'].trim()) {
    return headers['x-real-ip'].trim();
  }
  if (typeof headers['x-vercel-forwarded-for'] === 'string' && headers['x-vercel-forwarded-for'].trim()) {
    return headers['x-vercel-forwarded-for'].split(',')[0].trim();
  }
  /* v7.4 不信任用戶端可偽造的 x-forwarded-for，只用平台 header OWASP API8 */
  if (req && req.socket && req.socket.remoteAddress) return req.socket.remoteAddress;
  return 'unknown';
}

function readRawBody(req) {
  return new Promise(function (resolve, reject) {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', function (chunk) {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) { tooLarge = true; return; }
      chunks.push(chunk);
    });
    req.on('end', function () {
      resolve({ tooLarge, raw: tooLarge ? '' : Buffer.concat(chunks).toString('utf8') });
    });
    req.on('error', reject);
  });
}

async function handler(req, res) {
  function send(status, payload, headers) {
    res.statusCode = status;
    if (headers) Object.keys(headers).forEach(function (k) { res.setHeader(k, headers[k]); }); /* v7.7 Retry-After */
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.end(JSON.stringify(payload));
  }
  if (!req || req.method !== 'POST') {
    send(405, { error: '只接受 POST 請求' }, { Allow: 'POST' }); /* v8.4 RFC9110 */
    return;
  }
  const declared = Number(req.headers && req.headers['content-length']);
  if (declared > MAX_BODY_BYTES) {
    send(413, { error: '傳送的帳本太大了（超過 4MB），請先匯出備份再聯絡管理者' });
    return;
  }
  let body = req.body;
  if (body === undefined || body === null || body === '') {
    try {
      const read = await readRawBody(req);
      if (read.tooLarge) {
        send(413, { error: '傳送的帳本太大了（超過 4MB），請先匯出備份再聯絡管理者' });
        return;
      }
      body = read.raw;
    } catch (e) {
      send(400, { error: '請求格式錯誤：讀不到內容' });
      return;
    }
  }
  const result = await handleLedgerRequest(
    { body, ip: clientIp(req), contentType: req.headers && req.headers['content-type'] },
    { env: process.env }
  );
  send(result.status, result.body, result.headers);
}

module.exports = handler;
module.exports.default = handler;
module.exports.config = { api: { bodyParser: false } };
module.exports.handleLedgerRequest = handleLedgerRequest;
module.exports.createMemoryStore = createMemoryStore;
module.exports.createNeonStore = createNeonStore;
module.exports.NEON_SCHEMA_SQL = NEON_SCHEMA_SQL;
module.exports.NEON_RATE_COUNTER_MIGRATION_SQL = NEON_RATE_COUNTER_MIGRATION_SQL; /* v8.2 */
module.exports.RATE_COUNTER_CAP = RATE_COUNTER_CAP; /* v8.2 */
module.exports.validateState = validateState;
module.exports.roleOf = roleOf;
module.exports.parseRoleCodes = parseRoleCodes;
module.exports.roomKey = roomKey;
module.exports.MAX_BODY_BYTES = MAX_BODY_BYTES;
module.exports.RATE_LIMIT_MAX = RATE_LIMIT_MAX;
module.exports.CREATE_RATE_LIMIT_MAX = CREATE_RATE_LIMIT_MAX;
module.exports.clampFutureTimestamps = clampFutureTimestamps;
module.exports.CAS_MAX_ATTEMPTS = CAS_MAX_ATTEMPTS;
module.exports.retainPrevList = retainPrevList;
module.exports.collectStateIds = collectStateIds;
module.exports.MEMBER_PUSH_MAX_NEW_RECORDS = MEMBER_PUSH_MAX_NEW_RECORDS;
module.exports.MEMBER_PUSH_MAX_GROWTH_BYTES = MEMBER_PUSH_MAX_GROWTH_BYTES;
module.exports.cheapValidateState = cheapValidateState;
module.exports.normalizeIpForRateLimit = normalizeIpForRateLimit;
module.exports.tombstoneWarningFields = tombstoneWarningFields;
module.exports.validateRecordStructure = validateRecordStructure;
module.exports.GLOBAL_CREATE_RATE_LIMIT_MAX = GLOBAL_CREATE_RATE_LIMIT_MAX;
module.exports.GLOBAL_CREATE_DAILY_LIMIT_MAX = GLOBAL_CREATE_DAILY_LIMIT_MAX;
module.exports.GLOBAL_CREATE_DAILY_BYTES_MAX = GLOBAL_CREATE_DAILY_BYTES_MAX; /* v8.1 */
module.exports.CREATE_DAILY_BYTES_PER_IP_MAX = CREATE_DAILY_BYTES_PER_IP_MAX;
module.exports.CREATE_DAILY_PER_IP_MAX = CREATE_DAILY_PER_IP_MAX;
module.exports.stateEqualsForAck = stateEqualsForAck;
module.exports.MAX_ID_LENGTH = MAX_ID_LENGTH;
module.exports.MAX_DELETED_IDS = MAX_DELETED_IDS;
module.exports.fitRecordBytes = fitRecordBytes;
module.exports.MAX_RECORD_BYTES = MAX_RECORD_BYTES;
module.exports.MEMBER_CUMULATIVE_MAX_NEW_RECORDS = MEMBER_CUMULATIVE_MAX_NEW_RECORDS;
module.exports.MEMBER_CUMULATIVE_MAX_GROWTH_BYTES = MEMBER_CUMULATIVE_MAX_GROWTH_BYTES;
module.exports.MEMBER_CUMULATIVE_WINDOW_MS = MEMBER_CUMULATIVE_WINDOW_MS;
module.exports.parseIdempotencyKey = parseIdempotencyKey;

module.exports.clientIp = clientIp; /* v7.4 */
module.exports.fail429 = fail429; /* v7.7 */
