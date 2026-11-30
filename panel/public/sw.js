'use strict';

// Cache only the panel shell. API and export requests always use the network.
const CACHE = 'atproxy-shell-v73';
const HTML = ['/', '/index.html'];
const ASSETS = [
  '/styles.css',
  '/app.js',
  '/icon.svg',
  '/manifest.webmanifest',
  '/icon-192.png',
  '/icon-512.png'
];
const ASSET_PATHS = new Set(ASSETS);

function failedResponse() {
  if (typeof Response !== 'undefined' && typeof Response.error === 'function') {
    return Response.error();
  }
  return new Response('Offline', {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/plain; charset=utf-8' }
  });
}

async function cacheResponse(request, response) {
  if (!response || !response.ok) return;
  try {
    const cache = await caches.open(CACHE);
    await cache.put(request, response.clone());
  } catch (_) {
    // A full or unavailable cache must not break a successful network response.
  }
}

self.addEventListener('install', (event) => {
  // Wait for every asset so activation never exposes a partial new shell.
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(HTML.concat(ASSETS)))
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key.startsWith('atproxy-') && key !== CACHE)
          .map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (!event.data || event.data.type !== 'SKIP_WAITING') return;
  const update = self.skipWaiting();
  if (event.waitUntil) event.waitUntil(update);
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);

  if (request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname === '/api' || url.pathname.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then(async (response) => {
          await cacheResponse(request, response);
          return response;
        })
        .catch(async () => {
          const hit = await caches.match(request)
            || await caches.match('/')
            || await caches.match('/index.html');
          return hit || failedResponse();
        })
    );
    return;
  }

  if (!ASSET_PATHS.has(url.pathname)) return;

  event.respondWith(
    fetch(request)
      .then(async (response) => {
        await cacheResponse(request, response);
        return response;
      })
      .catch(async () => {
        // Never substitute an HTML shell for a missing script, style, or icon.
        const hit = await caches.match(request) || await caches.match(url.pathname);
        return hit || failedResponse();
      })
  );
});
