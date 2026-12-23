const CACHE_VERSION = '{asset_stamp}';
const CACHE_NAME = `cassocial-cache-${CACHE_VERSION}`;
const STRINGS_CACHE = 'cassocial-offline-strings';
const PRECACHE_ASSETS = [
  '/static/css/common.css?v={asset_stamp}',
  '/static/css/components.css?v={asset_stamp}',
  '/static/css/public.css?v={asset_stamp}',
  '/static/js/app.js?v={asset_stamp}',
  '/static/images/logo.svg?v={asset_stamp}'
];
const NAV_TIMEOUT_MS = 8000;
const VARIANT_KEY = '/__offline/current-variant';
const validVariant = value => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
const offlineKey = (variant, url) => new Request(`/__offline/${variant}${url.pathname}${url.search}`);

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(PRECACHE_ASSETS)));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys()
    .then(keys => Promise.all(keys
      .filter(key => key.startsWith('cassocial-cache-') && key !== CACHE_NAME)
      .map(key => caches.delete(key))))
    .then(() => self.clients.claim()));
});

self.addEventListener('message', event => {
  const data = event.data || {};
  if (data.type === 'SKIP_WAITING') {
    self.skipWaiting();
    return;
  }
  if (data.type === 'OFFLINE_VARIANT' && validVariant(data.variant || '')) {
    event.waitUntil(caches.open(CACHE_NAME)
      .then(cache => cache.put(VARIANT_KEY, new Response(data.variant))));
  }
});

function withTimeout(promise, milliseconds) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const error = new Error('navigation timeout');
      error.name = 'NavigationTimeoutError';
      reject(error);
    }, milliseconds);
    promise.then(value => { clearTimeout(timer); resolve(value); }, error => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    if (error && error.name === 'NavigationTimeoutError') throw error;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request), remaining);
  }
}

async function deleteOfflineCopies(cache, url) {
  const wanted = url.pathname + url.search;
  for (const key of await cache.keys()) {
    const path = new URL(key.url).pathname + new URL(key.url).search;
    if (!path.startsWith('/__offline/')) continue;
    const rest = path.slice('/__offline/'.length);
    const slash = rest.indexOf('/');
    if (slash > 0 && rest.slice(slash) === wanted) await cache.delete(key);
  }
}

async function currentVariant(cache) {
  const stored = await cache.match(VARIANT_KEY);
  return stored ? stored.text() : '';
}

function escapeHtml(value) {
  return String(value).replace(/[&<>\"]/g, character => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'
  })[character]);
}

async function offlineFallbackResponse(pageURL) {
  const defaults = {
    lang: 'en', dir: 'ltr', title: 'Offline', heading: 'You are offline',
    message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
    unavailable_title: 'Site not responding',
    unavailable_heading: 'The site did not respond',
    unavailable_message: 'The site did not respond. This page will try again automatically.',
    reload: 'Reload'
  };
  let strings = defaults;
  try {
    const stored = await (await caches.open(STRINGS_CACHE)).match('/offline-strings.json');
    if (stored) strings = Object.assign({}, defaults, await stored.json());
  } catch (_) {
    strings = defaults;
  }
  const offline = self.navigator.onLine === false;
  const title = offline ? strings.title : strings.unavailable_title;
  const heading = offline ? strings.heading : strings.unavailable_heading;
  const message = offline ? strings.message : strings.unavailable_message;
  const retryLink = new URL(pageURL).href;
  return new Response('<!doctype html><html lang="' + escapeHtml(strings.lang) + '" dir="' + escapeHtml(strings.dir) + '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>' + escapeHtml(title) + '</title></head><body><main id="main-content" class="site-main" role="alert"><h1>' + escapeHtml(heading) + '</h1><p>' + escapeHtml(message) + '</p><a href="' + escapeHtml(retryLink) + '">' + escapeHtml(strings.reload) + '</a></main></body></html>', {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    event.respondWith(fetchNavigation(request).then(response => {
      const variant = response.headers.get('X-Offline-Variant') || '';
      caches.open(CACHE_NAME).then(cache => {
        if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && validVariant(variant)) {
          cache.put(offlineKey(variant, url), response.clone());
        } else {
          deleteOfflineCopies(cache, url);
        }
      });
      return response;
    }).catch(async () => {
      const cache = await caches.open(CACHE_NAME);
      const variant = await currentVariant(cache);
      return (variant && await cache.match(offlineKey(variant, url))) || offlineFallbackResponse(url.href);
    }).catch(() => offlineFallbackResponse(url.href)));
    return;
  }

  if (url.pathname.startsWith('/static/')) {
    event.respondWith(caches.open(CACHE_NAME).then(async cache => {
      const cached = await cache.match(request);
      if (cached) return cached;
      const response = await fetch(request);
      if (response.ok && !response.redirected) await cache.put(request, response.clone());
      return response;
    }).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
    return;
  }

  event.respondWith(fetch(request).catch(async () => {
    const cached = await (await caches.open(CACHE_NAME)).match(request);
    return cached || new Response('', { status: 504, statusText: 'Gateway Timeout' });
  }));
});
