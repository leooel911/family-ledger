'use strict';
/* 伺服器端合併：與前端 index.html 的 mergeLedger 完全一致的邏輯。
   規則（不是整檔 last-writer-wins）：
   - 消費 / 儲值 / 成員：按 id 合併，updatedAt 較新者勝；done / checked 用 OR 合併。
   - 刪除：deletedIds 墓碑，合併時刪除對應筆，墓碑保留、已刪不復活。
   - 行程欄位（名稱 / 日期 / 目的地 / 顏色 theme / 預算 / 幣種 fx）：行程 updatedAt 較新者勝，
     但消費 / 儲值 / 成員清單仍按 id 逐筆合併。目的地、幣種、成員、顏色全部是資料，
     不是程式寫死：改清邁 / 首爾、改 THB / KRW / 自訂幣種、改成員名都走這條合併。
   - 自訂幣種按 code、常用目的地按 id 合併，updatedAt 較新者勝；
     刪除墓碑（currency:<CODE> / 目的地 id）比該筆新時才刪除，重新加入（時間較新）可復活。
   - 雲端整體較舊不覆蓋本機：逐筆 updatedAt 比較，較舊的筆一律輸給較新的筆。 */

function syncUidFallback() {
  return 'id' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}
function syncEnsureRecord(r, fallbackTs) {
  if (!r || typeof r !== 'object') return r;
  if (!r.id) {
    /* 舊紀錄缺 id：用內容雜湊產生穩定 id，兩支手機同一筆會得到同 id，不重複 */
    var str = JSON.stringify(r); var h = 0;
    for (var i = 0; i < str.length; i++) h = ((h * 33) ^ str.charCodeAt(i)) >>> 0;
    r.id = 'legacy-' + h.toString(36) + '-' + str.length;
  }
  /* 缺 updatedAt 的舊紀錄視為最舊，不覆蓋家人較新的修改 */
  if (!r.updatedAt) r.updatedAt = Number(r.createdAt) || 1;
  return r;
}
/* 與前端 normalizeFx 一致的最小版：伺服器不抓匯率，只保證 fx 結構完整、不遺失。 */
function normalizeFx(trip, legacyRate) {
  const fx = (trip && trip.fx && typeof trip.fx === 'object') ? trip.fx : {};
  const from = (typeof fx.from === 'string' && /^[A-Z]{3}$/.test(fx.from)) ? fx.from : 'THB';
  const to = (typeof fx.to === 'string' && /^[A-Z]{3}$/.test(fx.to)) ? fx.to : 'TWD';
  let rate = Number(fx.rate);
  if (!(rate > 0)) {
    rate = (from === 'THB' && to === 'TWD' && Number(legacyRate) > 0)
      ? Number(legacyRate)
      : (from === to ? 1 : 0); /* v6.3 未知幣別對不套 0.93 */
  }
  trip.fx = {
    from, to, rate,
    mode: fx.mode === 'manual' ? 'manual' : 'auto',
    source: typeof fx.source === 'string' ? fx.source.slice(0, 100) : '預設匯率', /* v6.9 型別淨化 */
    updatedAt: fx.updatedAt || null,
    autoRate: Number(fx.autoRate) > 0 ? Number(fx.autoRate) : null,
    error: typeof fx.error === 'string' ? fx.error.slice(0, 200) : null,
  };
  return trip.fx;
}
/* 每筆消費 / 儲值 / 行程 / 成員都要有 id 與 updatedAt；舊資料沒有就補上。 */
const STATE_KEYS = ['version','rate','trips','activeTripId','deletedIds','customCurrencies','favoriteDestinations','updatedAt'];
/* v6.9 內層欄位 allowlist：未知欄位不進雲端，防灌爆磚化 */
const INNER_KEYS = {
  trip: ['id','name','destination','startDate','endDate','theme','fx','budget','members','deletedMembers','expenses','topups','settlementPaid','createdAt','updatedAt'],
  member: ['id','name','createdAt','updatedAt','deletedAt'],
  expense: ['id','date','amount','category','note','payer','split','participants','custom','createdAt','updatedAt','done','checked','createdBy','updatedBy'], /* v8.3 誰記誰改 */
  topup: ['id','date','amount','memberId','note','createdAt','updatedAt','createdBy','updatedBy'],
  settlementPaid: ['id','kind','from','to','amount','paid','paidAt','createdAt','updatedAt','markedBy'], /* v8.4 誰打勾 */
  budget: ['total','byCategory'],
  fx: ['from','to','rate','mode','source','updatedAt','autoRate','error'],
  customCurrency: ['code','name','symbol','createdAt','updatedAt'],
  favoriteDestination: ['id','name','createdAt','updatedAt'],
  deletedId: ['id','kind','updatedAt','deletedBy','label','amount','tripId','snapshot'], /* v8.4 誰刪除+還原快照 */
};
function stripUnknown(obj, keys) {
  if (!obj || typeof obj !== 'object') return obj;
  Object.keys(obj).forEach(function (k) { if (keys.indexOf(k) === -1) delete obj[k]; });
  return obj;
}
function normalizeState(s) {
  if (!s || typeof s !== 'object') return s;
  /* v6.7 頂層欄位 allowlist：未知欄位不進雲端，防累積灌爆到同步卡死 */
  Object.keys(s).forEach(function (k) { if (STATE_KEYS.indexOf(k) === -1) delete s[k]; });
  const now = Date.now();
  if (!Array.isArray(s.deletedIds)) s.deletedIds = [];
  if (!s.updatedAt) s.updatedAt = now;
  if (!Array.isArray(s.trips)) s.trips = [];
  (s.deletedIds || []).forEach(function (d) { stripUnknown(d, INNER_KEYS.deletedId); if (d && d.snapshot) stripUnknown(d.snapshot, INNER_KEYS.expense.concat(INNER_KEYS.topup)); }); /* v8.4 快照內層allowlist */
  (s.customCurrencies || []).forEach(function (c) { stripUnknown(c, INNER_KEYS.customCurrency); });
  (s.favoriteDestinations || []).forEach(function (d) { stripUnknown(d, INNER_KEYS.favoriteDestination); });
  s.trips.forEach(function (t) {
    if (!t || typeof t !== 'object') return;
    stripUnknown(t, INNER_KEYS.trip);
    stripUnknown(t.budget, INNER_KEYS.budget);
    stripUnknown(t.fx, INNER_KEYS.fx);
    (t.members || []).forEach(function (m) { stripUnknown(m, INNER_KEYS.member); });
    (t.deletedMembers || []).forEach(function (m) { stripUnknown(m, INNER_KEYS.member); });
    (t.expenses || []).forEach(function (e) { stripUnknown(e, INNER_KEYS.expense); if (e && e.custom) stripUnknown(e.custom, ['type','values']); });
    (t.topups || []).forEach(function (x) { stripUnknown(x, INNER_KEYS.topup); });
    (t.settlementPaid || []).forEach(function (m) { stripUnknown(m, INNER_KEYS.settlementPaid); });
    syncEnsureRecord(t, now);
    try { normalizeFx(t, s.rate); } catch (e) { /* fx 異常不擋合併 */ }
    if (typeof t.destination !== 'string') t.destination = '';
    if (typeof t.theme !== 'string') t.theme = '';
    if (!Array.isArray(t.members)) t.members = [];
    if (!Array.isArray(t.deletedMembers)) t.deletedMembers = [];
    if (!Array.isArray(t.expenses)) t.expenses = [];
    if (!Array.isArray(t.topups)) t.topups = [];
    if (!Array.isArray(t.settlementPaid)) t.settlementPaid = []; /* v6.6 舊資料相容 */
    t.settlementPaid = t.settlementPaid.filter(function (m) {
      return m && typeof m === 'object' && typeof m.id === 'string' && m.id &&
        (m.kind === 'personal' || m.kind === 'pool') &&
        typeof m.from === 'string' && m.from && typeof m.to === 'string' && m.to &&
        isFinite(Number(m.amount)) && Number(m.amount) > 0;
    }).map(function (m) {
      m.amount = Math.round(Number(m.amount) * 100) / 100;
      m.paid = !!m.paid;
      if (!m.updatedAt) m.updatedAt = Number(m.paidAt) || 1;
      return m;
    });
    if (!t.budget || typeof t.budget !== 'object') t.budget = { total: 0, byCategory: {} };
    if (!t.budget.byCategory || typeof t.budget.byCategory !== 'object') t.budget.byCategory = {};
    t.budget.total = Math.round(Number(t.budget.total) || 0);
    Object.keys(t.budget.byCategory).forEach(function (k) {
      t.budget.byCategory[k] = Math.round(Number(t.budget.byCategory[k]) || 0);
    });
    t.members.forEach(function (m) { syncEnsureRecord(m, now); });
    t.deletedMembers.forEach(function (m) { syncEnsureRecord(m, now); });
    t.expenses.forEach(function (e) { syncEnsureRecord(e, now);
      if (e && !Array.isArray(e.participants) && e.split !== 'self') { /* v7.0 空陣列是刻意值不回填，缺欄位才補快照 */
        e.participants = t.members.map(function (m) { return m.id; }); /* 舊紀錄分攤快照，之後增刪成員不改歷史 */
      } });
    t.topups.forEach(function (x) { syncEnsureRecord(x, now); });
  });
  return s;
}
function syncTombstoneMap(deletedIds) {
  const m = Object.create(null); /* v6.5 __proto__ 墓碑不消失 */
  (deletedIds || []).forEach(function (d) { if (d && d.id) m[d.id] = d; });
  return m;
}
function mergeRecordLists(localList, remoteList, tomb) {
  const map = new Map(); /* v6.7 Map 防 __proto__/constructor id 消失 */
  const order = [];
  function put(r) {
    if (!r || !r.id) return;
    if (tomb && tomb[r.id] && (Number(tomb[r.id].updatedAt) || 0) >= (Number(r.updatedAt) || 0)) return; /* 墓碑與紀錄比新舊，離線編輯較新不遺失 */
    const ex = map.get(r.id);
    if (!ex) { map.set(r.id, r); order.push(r.id); return; }
    const rTs = Number(r.updatedAt) || 0;
    const exTs = Number(ex.updatedAt) || 0;
    /* v6.7 同時間戳用內容字典序決勝，合併方向不同結果一致，不靜默亂跳 */
    const newer = rTs > exTs ? r : (rTs < exTs ? ex : (JSON.stringify(r) >= JSON.stringify(ex) ? r : ex));
    /* v7.0 整筆新者勝：刪掉的欄位不復活，取消勾選不被舊值蓋回 */
    const merged = Object.assign({}, newer);
    merged.updatedAt = Math.max(rTs, exTs);
    map.set(r.id, merged);
  }
  (localList || []).forEach(put);
  (remoteList || []).forEach(put);
  return order.map(function (id) { return map.get(id); });
}
function mergeDeletedIds(a, b) {
  const map = Object.create(null);
  (a || []).concat(b || []).forEach(function (d) {
    if (!d || !d.id) return;
    const ex = map[d.id];
    if (!ex || (Number(d.updatedAt) || 0) > (Number(ex.updatedAt) || 0)) map[d.id] = d;
  });
  return Object.keys(map).map(function (id) { return map[id]; });
}
function cloneJson(o) { return JSON.parse(JSON.stringify(o)); }
/* 自訂幣種（key=code）/ 常用目的地（key=id）：新者勝，墓碑較新才刪。 */
function mergeKeyedList(localList, remoteList, keyOf, tomb, tombIdOf) {
  const map = new Map();
  const order = [];
  function put(item) {
    if (!item || typeof item !== 'object') return;
    const key = keyOf(item);
    if (!key) return;
    const ex = map.get(key);
    if (!ex) { map.set(key, item); order.push(key); return; }
    const iTs = Number(item.updatedAt) || 0, eTs = Number(ex.updatedAt) || 0;
    if (iTs > eTs || (iTs === eTs && JSON.stringify(item) >= JSON.stringify(ex))) map.set(key, item);
  }
  (localList || []).forEach(put);
  (remoteList || []).forEach(put);
  return order
    .map(function (key) { return map.get(key); })
    .filter(function (item) {
      const tombId = tombIdOf(item);
      const stone = tombId && tomb ? tomb[tombId] : null;
      if (!stone) return true;
      return (Number(item.updatedAt) || 0) > (Number(stone.updatedAt) || 0);
    });
}
function mergeLedger(local, remote) {
  local = normalizeState(cloneJson(local || {}));
  if (!remote || typeof remote !== 'object' || !Array.isArray(remote.trips)) return local;
  remote = normalizeState(cloneJson(remote));
  const localTs = Number(local.updatedAt) || 0;
  const remoteTs = Number(remote.updatedAt) || 0;
  const tomb = syncTombstoneMap(mergeDeletedIds(local.deletedIds, remote.deletedIds));
  const tripMap = new Map();
  const order = [];
  local.trips.forEach(function (t) {
    if (!t || !t.id) return;
    if (!tripMap.has(t.id)) order.push(t.id);
    tripMap.set(t.id, cloneJson(t));
  });
  remote.trips.forEach(function (rt) {
    if (!rt || !rt.id || (tomb[rt.id] && (Number(tomb[rt.id].updatedAt)||0) >= (Number(rt.updatedAt)||0))) return; /* v6.3 */
    const lt = tripMap.get(rt.id);
    if (!lt) { tripMap.set(rt.id, cloneJson(rt)); order.push(rt.id); return; }
    const newer = (Number(rt.updatedAt) || 0) > (Number(lt.updatedAt) || 0) ? rt : lt;
    const merged = cloneJson(lt);
    merged.name = newer.name;
    merged.startDate = newer.startDate;
    merged.endDate = newer.endDate;
    merged.budget = cloneJson(newer.budget || { total: 0, byCategory: {} });
    if (newer.fx) merged.fx = cloneJson(newer.fx); /* 每個行程自己的幣種/匯率，較新者勝 */
    merged.destination = (typeof newer.destination === 'string') ? newer.destination : (lt.destination || '');
    merged.theme = (typeof newer.theme === 'string') ? newer.theme : (lt.theme || '');
    merged.updatedAt = Math.max(Number(lt.updatedAt) || 0, Number(rt.updatedAt) || 0);
    const delM = {};
    (lt.deletedMembers || []).concat(rt.deletedMembers || []).forEach(function (m) {
      if (m && m.id && (!delM[m.id] || (Number(m.deletedAt||m.updatedAt)||0) > (Number(delM[m.id].deletedAt||delM[m.id].updatedAt)||0))) delM[m.id] = m;
    });
    merged.members = mergeRecordLists(lt.members, rt.members, tomb)
      .filter(function (m) { const d=delM[m.id]; return !d || (Number(m.updatedAt)||0) > (Number(d.deletedAt||d.updatedAt)||0); });
    merged.deletedMembers = Object.keys(delM).filter(function(id){return !merged.members.some(function(m){return m.id===id;});}).map(function (id) { return delM[id]; });
    merged.expenses = mergeRecordLists(lt.expenses, rt.expenses, tomb);
    merged.topups = mergeRecordLists(lt.topups, rt.topups, tomb);
    merged.settlementPaid = mergeRecordLists(lt.settlementPaid, rt.settlementPaid, tomb); /* v6.6 已付款標記逐筆合併 */
    tripMap.set(rt.id, merged);
  });
  const trips = order
    .filter(function (id) { const t=tripMap.get(id); return !tomb[id] || (Number(t.updatedAt)||0) > (Number(tomb[id].updatedAt)||0); })
    .map(function (id) { return tripMap.get(id); });
  let activeId = remoteTs > localTs ? remote.activeTripId : local.activeTripId; /* v7.0 較新裝置的目前行程勝 */
  const activeExists = trips.some(function (t) { return t.id === activeId; });
  if (!activeExists) {
    const __other = remoteTs > localTs ? local.activeTripId : remote.activeTripId;
    activeId = (__other && trips.some(function (t) { return t.id === __other; }))
      ? __other
      : (trips[0] ? trips[0].id : local.activeTripId);
  }
  const rate = remoteTs > localTs ? (Number(remote.rate) || local.rate) : local.rate;
  /* 保留原 App 其他頂層欄位，不要在合併時弄丟 */
  const out = cloneJson(local);
  out.version = 1;
  out.rate = rate;
  out.trips = trips;
  out.activeTripId = activeId;
  out.deletedIds = mergeDeletedIds(local.deletedIds, remote.deletedIds);
  out.updatedAt = Math.max(localTs, remoteTs);
  const customCurrencies = mergeKeyedList(
    local.customCurrencies, remote.customCurrencies,
    function (c) { return c && c.code ? String(c.code).toUpperCase() : ''; },
    tomb,
    function (c) { return 'currency:' + String(c.code || '').toUpperCase(); }
  );
  if (customCurrencies.length || local.customCurrencies || remote.customCurrencies) {
    out.customCurrencies = customCurrencies;
  }
  const favoriteDestinations = mergeKeyedList(
    local.favoriteDestinations, remote.favoriteDestinations,
    function (d) { return d && (d.id || d.name) ? String(d.id || d.name) : ''; },
    tomb,
    function (d) { return d && d.id ? d.id : ''; }
  );
  if (favoriteDestinations.length || local.favoriteDestinations || remote.favoriteDestinations) {
    out.favoriteDestinations = favoriteDestinations;
  }
  /* v6.7 不再保留未知頂層欄位（allowlist 已在 normalizeState 處理） */
  return out;
}

module.exports = {
  normalizeState,
  normalizeFx,
  mergeLedger,
  mergeRecordLists,
  mergeDeletedIds,
  mergeKeyedList,
};
/* v8.3 P0 同步超上限自動瘦身修復：合併結果被 validator 擋下時，不叫使用者刪紀錄。
   根因類別：舊雲端資料在新 validator 下不合格（全域重複 id、付款人已刪不在名單、
   墓碑/已付款標記累積、空範例行程重複），訊息卻一律寫「超過上限」誤導。
   修復只做無損/低損整理：重複 id 換新 id 並同步改引用、缺失成員補已刪除佔位、
   墓碑去重保留最新、已付款標記去重、空行程重複只留一趟。消費/儲值紀錄不刪。 */
function repairStateForSync(input, opts) {
  const maxDeleted = (opts && opts.maxDeletedIds) || 20000;
  const maxBytes = (opts && opts.maxBytes) || 3800000;
  const s = normalizeState(cloneJson(input || {}));
  let seq = 0;
  const freshId = function (base) { seq++; return String(base || 'id').slice(0, 440) + '-r' + seq + '-' + Date.now().toString(36); };
  // 墓碑去重（保留最新）+ 超量保留最新
  s.deletedIds = mergeDeletedIds(s.deletedIds, []);
  if (s.deletedIds.length > maxDeleted) s.deletedIds = s.deletedIds.slice().sort((a,b)=>(Number(a.updatedAt)||0)-(Number(b.updatedAt)||0)).slice(-maxDeleted);
  // 空的同名範例行程重複：只留最新一趟（無消費無儲值，紀錄不遺失）
  const seenEmptySample = new Set();
  s.trips = s.trips.filter(function (t) {
    const empty = !(t.expenses||[]).length && !(t.topups||[]).length;
    if (empty && t.name === '範例行程（可刪除）') {
      if (seenEmptySample.has(t.name)) return false;
      seenEmptySample.add(t.name);
    }
    return true;
  });
  const seenGlobal = new Set();
  s.trips.forEach(function (t) {
    if (seenGlobal.has(t.id)) t.id = freshId(t.id);
    seenGlobal.add(t.id);
    // 成員/已刪除成員同 id：保留較新一邊
    const activeIds = new Set((t.members||[]).map(m=>m.id));
    t.deletedMembers = (t.deletedMembers||[]).filter(m => !activeIds.has(m.id));
    const remap = {}; // 舊 member id -> 新 id（僅本行程重複時）
    ['members','deletedMembers'].forEach(function (listName) {
      (t[listName]||[]).forEach(function (m) {
        if (seenGlobal.has(m.id)) { const nid = freshId(m.id); remap[m.id] = nid; m.id = nid; }
        seenGlobal.add(m.id);
        if (!m.name) m.name = '已刪除成員';
        if (m.name.length > 50) m.name = m.name.slice(0,50);
      });
    });
    const memberIds = new Set([].concat(t.members||[], t.deletedMembers||[]).map(m=>m.id));
    const ensureMember = function (id) {
      if (!id || id === 'pool' || memberIds.has(id)) return id;
      const nid = seenGlobal.has(id) ? freshId(id) : id;
      t.deletedMembers.push({ id: nid, name: '已刪除成員', updatedAt: 1 });
      memberIds.add(nid); seenGlobal.add(nid);
      return nid;
    };
    (t.expenses||[]).forEach(function (e) {
      if (seenGlobal.has(e.id)) e.id = freshId(e.id);
      seenGlobal.add(e.id);
      if (remap[e.payer]) e.payer = remap[e.payer];
      e.payer = e.payer === 'pool' ? 'pool' : ensureMember(e.payer);
      e.participants = Array.from(new Set((e.participants||[]).map(pid => ensureMember(remap[pid]||pid))));
      if (e.custom && e.custom.values) {
        const vals = {};
        Object.keys(e.custom.values).forEach(function (k) {
          const nk = ensureMember(remap[k]||k);
          const v = Number(e.custom.values[k]);
          if (isFinite(v) && v > 0) vals[nk] = (vals[nk]||0) + v;
        });
        if (!Object.keys(vals).length) { e.custom = null; if (e.split==='custom') e.split='avg'; }
        else {
          e.custom.values = vals;
          if (e.custom.type === 'amount') {
            let sum = Object.values(vals).reduce((a,b)=>a+b,0);
            if (sum > Number(e.amount) + 0.01) { // 等比縮回金額內，保留相對分攤
              const f = Number(e.amount) / sum;
              Object.keys(vals).forEach(k=>{ vals[k]=Math.round(vals[k]*f*100)/100; });
            }
          }
        }
      }
      if (e.note && e.note.length > 500) e.note = e.note.slice(0,500);
    });
    (t.topups||[]).forEach(function (x) {
      if (seenGlobal.has(x.id)) x.id = freshId(x.id);
      seenGlobal.add(x.id);
      x.memberId = ensureMember(remap[x.memberId]||x.memberId);
    });
    // 已付款標記：去重（同 kind/from/to/amount 留最新）+ 無效引用丟棄（標記非帳目紀錄）
    const markMap = new Map();
    (t.settlementPaid||[]).forEach(function (m) {
      m.from = remap[m.from]||m.from; m.to = remap[m.to]||m.to;
      const okRef = m.kind==='pool'
        ? ((memberIds.has(m.from)&&m.to==='__pool__')||(m.from==='__pool__'&&memberIds.has(m.to)))
        : (memberIds.has(m.from)&&memberIds.has(m.to));
      if (!okRef || m.from===m.to || !(Number(m.amount)>0)) return;
      if (seenGlobal.has(m.id)) m.id = freshId(m.id);
      seenGlobal.add(m.id);
      const key = String(m.id); /* v8.4 只以id去重,同額同雙方不同筆付款不併掉 */
      const ex = markMap.get(key);
      if (!ex || (Number(m.updatedAt)||0) >= (Number(ex.updatedAt)||0)) markMap.set(key,m);
    });
    t.settlementPaid = Array.from(markMap.values())
      .sort((a,b)=>(Number(a.updatedAt)||0)-(Number(b.updatedAt)||0)).slice(-1000);
    // 已刪除成員超量：只保留被紀錄引用的
    if ((t.deletedMembers||[]).length > 200) {
      const ref = new Set();
      (t.expenses||[]).forEach(e=>{ ref.add(e.payer); (e.participants||[]).forEach(p=>ref.add(p)); });
      (t.topups||[]).forEach(x=>ref.add(x.memberId));
      t.deletedMembers = t.deletedMembers.filter(m=>ref.has(m.id)).slice(-200);
    }
  });
  if (!s.trips.some(t=>t.id===s.activeTripId)) s.activeTripId = s.trips[0] ? s.trips[0].id : null;
  // 位元組超量瘦身：先砍最舊墓碑，再砍最舊已付款標記（都不刪消費/儲值）
  const bytes = () => Buffer.byteLength(JSON.stringify(s),'utf8');
  while (bytes() > maxBytes && s.deletedIds.length > 100) {
    s.deletedIds = s.deletedIds.slice().sort((a,b)=>(Number(a.updatedAt)||0)-(Number(b.updatedAt)||0)).slice(Math.ceil(s.deletedIds.length/2));
  }
  while (bytes() > maxBytes && s.trips.some(t=>(t.settlementPaid||[]).length)) {
    s.trips.forEach(t=>{ t.settlementPaid=(t.settlementPaid||[]).slice(Math.ceil(t.settlementPaid.length/2)); });
  }
  return s;
}
module.exports.repairStateForSync = repairStateForSync;
