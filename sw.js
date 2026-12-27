/**
 * GateWatch / Sportello — Offline-First Service Worker (v0.1)
 * Cache-first for same-origin static assets; blocks all cross-origin network calls.
 */

const CACHE_NAME = "gatewatch-pwa-v0.1.0";
const ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./crypto_core.mjs",
  "./app.js",
  "./manifest.webmanifest",
  "./icon.svg",
  "./icon-192.png",
  "./icon-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const reqUrl = new URL(event.request.url);
  // Strict zero-egress guarantee: never proxy cross-origin requests
  if (reqUrl.origin !== self.location.origin) {
    event.respondWith(new Response("Blocked by GateWatch offline policy", { status: 403 }));
    return;
  }
  if (event.request.method !== "GET") {
    event.respondWith(new Response("Method not allowed offline", { status: 405 }));
    return;
  }
  event.respondWith(
    caches.match(event.request).then((cached) => {
      if (cached) return cached;
      return fetch(event.request).then((resp) => {
        if (resp && resp.ok && resp.type === "basic") {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        }
        return resp;
      });
    })
  );
});
