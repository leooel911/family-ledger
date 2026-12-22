'use strict';
/* 旅遊分帳 Service Worker v7.6：離線冷啟動可開。
   網路優先：有網路永遠拿最新版；離線才用快取的 app shell。
   同步 API（/api/）永不快取，帳本資料不進 Cache Storage。 */
var CACHE = 'travel-ledger-shell-v7.6';
var SHELL = ['./', './index.html', './manifest.webmanifest', './icon.svg'];

self.addEventListener('install', function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(SHELL); }).then(function () { return self.skipWaiting(); }));
});
self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k.indexOf('travel-ledger-shell-') === 0 && k !== CACHE; }).map(function (k) { return caches.delete(k); })); /* v7.1 只刪自己前綴 */
  }).then(function () { return self.clients.claim(); }));
});
self.addEventListener('fetch', function (e) {
  var url = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  if (url.pathname.indexOf('/api/') !== -1) return; /* 同步 API 不快取 */
  if (url.origin !== self.location.origin) return;
  /* v7.1 只快取白名單 shell，其餘同源請求不進快取 */
  var __path = url.pathname;
  var __isShell = __path === '/' || /\/(index\.html|manifest\.webmanifest|icon\.svg)$/.test(__path);
  if (!__isShell) return;
  e.respondWith(
    fetch(e.request).then(function (res) {
      if (!res.ok) return caches.match('./index.html').then(function (hit) { return hit || res; }); /* v7.6 5xx 退回快取 shell */
      var copy = res.clone();
      var __key = __path === '/' ? './' : '.' + __path; /* v7.6 快取鍵剝 query，邀請參數不進 Cache Storage */
      e.waitUntil(caches.open(CACHE).then(function (c) { return c.put(__key, copy); }));
      return res;
    }).catch(function () {
      return caches.match(e.request).then(function (hit) {
        return hit || caches.match('./index.html');
      });
    })
  );
});
