'use strict';
/* 旅遊分帳 Service Worker v9.13：離線冷啟動可開。
   網路優先：有網路永遠拿最新版；離線才用快取的 app shell。
   同步 API（/api/）永不快取，帳本資料不進 Cache Storage。 */
var CACHE = 'travel-ledger-shell-v9.13';
var SHELL = ['./', './index.html', './manifest.webmanifest', './icon.svg'];

self.addEventListener('install', function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(SHELL.map(function(u){return new Request(u,{cache:'reload'});})); }).then(function () { return self.skipWaiting(); })); /* v9.13 安裝時繞過 HTTP 快取抓最新 shell */
});
self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); })); /* v7.1 只刪自己前綴 */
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
    fetch(e.request,{cache:'no-store'}).then(function (res) {
      if (!res.ok) { if (__path !== '/' && !/\/index\.html$/.test(__path)) return caches.match('.' + __path).then(function (hit) { return hit || res; }); return caches.match('./index.html').then(function (hit) { return hit || res; }); } /* v8.8 icon/manifest 5xx不回html冒充 */
      var copy = res.clone();
      var __key = __path === '/' ? './' : '.' + __path; /* v8.0 快取鍵剝 query，邀請參數不進 Cache Storage */
      e.waitUntil(caches.open(CACHE).then(function (c) { return c.put(__key, copy); }));
      return res;
    }).catch(function () {
      return caches.match(e.request).then(function (hit) {
        if (hit) return hit;
        if (__path !== '/' && !/\/index\.html$/.test(__path)) return caches.match('.' + __path).then(function (h2) { return h2 || Response.error(); }); /* v8.9 離線icon/manifest不回html冒充 */
        return caches.match('./index.html');
      });
    })
  );
});

self.addEventListener('push', function (event) {
  var data = {};
  try { data = event.data ? event.data.json() : {}; } catch (e) { data = { body: event.data ? event.data.text() : '' }; }
  event.waitUntil(self.registration.showNotification(data.title || '旅遊分帳', {
    body: data.body || '團員新增了一筆消費',
    icon: '/icon.svg', badge: '/icon.svg',
    data: { url: data.url || '/' }, tag: data.tag || 'ledger-new', renotify: true /* v9.8 同tag新消費重新提醒,不被舊通知靜默取代 */
  }));
});
self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var url = (event.notification.data && event.notification.data.url) || '/';
  if (typeof url !== 'string' || url.charAt(0) !== '/' || url.charAt(1) === '/' || url.indexOf('\\') !== -1 || /[\u0000-\u001F\u007F]/.test(url)) url = '/'; /* v9.8 通知連結只開本站路徑,反斜線/控制字元(/\\evil)也不開外部網址 */
  event.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (list) {
    for (var i = 0; i < list.length; i++) { if ('focus' in list[i]) { var c=list[i]; if (c.url && new URL(c.url).pathname !== url && 'navigate' in c) return c.navigate(url).then(function(n){return (n||c).focus();}).catch(function(){return c.focus();}); return c.focus(); } } /* v9.8 已開視窗也要導到通知路徑,不只聚焦舊頁 */
    return clients.openWindow(url);
  }));
});
