const CACHE_NAME = 'mdmap-pwa-v56';

// Solo assets públicos y estáticos (nunca '/', '/index.html' ni '/images/')
const PRECACHE_ASSETS = [
  '/login.html',
  '/manifest.json',
  '/assets/mdmap-vendor.js',
  '/assets/katex/katex.min.css',
  '/assets/katex/katex.min.js',
  '/assets/codemirror.css',
  '/assets/codemirror.js',
  '/assets/markdown.js',
  '/assets/continuelist.js',
  '/assets/placeholder.js',
  '/api/pwa-icon?size=192',
  '/api/pwa-icon?size=512'
];

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;

  const url = new URL(e.request.url);

  // Ignorar orígenes externos, llamadas a /api/ (salvo icono PWA) e imágenes privadas
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') && url.pathname !== '/api/pwa-icon') return;
  if (url.pathname.startsWith('/images/')) return;

  // 1. Entrada principal ('/' o '/index.html'): siempre red, sin caché
  if (url.pathname === '/' || url.pathname === '/index.html') {
    e.respondWith(
      fetch(e.request, { cache: 'no-store' })
        .then((res) => {
          if (res.redirected && new URL(res.url).pathname === '/login.html') {
            return Response.redirect('/login.html', 302);
          }
          if (res.status === 401 || res.status === 403) {
            return Response.redirect('/login.html', 302);
          }
          return res;
        })
        .catch(() => Response.redirect('/login.html', 302))
    );
    return;
  }

  // 2. Assets estáticos (/assets/, fuentes KaTeX e icono): Cache-First
  if (url.pathname.startsWith('/assets/') || url.pathname === '/api/pwa-icon') {
    e.respondWith(
      caches.match(e.request).then((cached) => {
        if (cached) return cached;
        return fetch(e.request).then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(e.request, copy));
          }
          return res;
        }).catch(() => Response.error());
      })
    );
    return;
  }

  // 3. Resto de públicos (/login.html, /manifest.json): Network-First con respaldo en caché
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(e.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(e.request).then((c) => c || Response.error()))
  );
});

self.addEventListener('push', (event) => {
  let data = {
    title: 'mdmap Agenda',
    body: 'Tienes un recordatorio pendiente.',
    tag: 'mdmap-agenda',
    file: '',
    actionToken: '',
    actions: []
  };
  try {
    if (event.data) data = { ...data, ...event.data.json() };
  } catch {
    if (event.data) data.body = event.data.text();
  }

  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      tag: data.tag || 'mdmap-agenda',
      renotify: true,
      icon: '/api/pwa-icon?size=192',
      badge: '/api/pwa-icon?size=192',
      actions: Array.isArray(data.actions) ? data.actions.slice(0, 2) : [],
      data: {
        file: data.file || '',
        actionToken: data.actionToken || ''
      }
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  const notif = event.notification;
  const action = event.action || '';
  const targetFile = notif.data?.file || '';
  const actionToken = notif.data?.actionToken || '';
  notif.close();

  // Botones de acción rápida en segundo plano (sin abrir la app)
  if ((action === 'done' || action === 'snooze') && actionToken) {
    event.waitUntil(
      fetch('/api/push/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ action, token: actionToken })
      })
        .then(async (res) => {
          if (!res.ok) throw new Error('HTTP ' + res.status);
          if (action === 'done' && targetFile) {
            const windowClients = await clients.matchAll({ type: 'window', includeUncontrolled: true });
            for (const client of windowClients) {
              if (client.url.startsWith(self.location.origin)) {
                client.postMessage({ type: 'NOTE_UPDATED', file: targetFile });
              }
            }
          }
        })
        .catch(() =>
          self.registration.showNotification('mdmap · Acción no aplicada', {
            body: 'No se pudo conectar con el servidor. Abre la nota para actualizarla.',
            tag: 'mdmap-action-error',
            icon: '/api/pwa-icon?size=192'
          })
        )
    );
    return;
  }

  // Toque en el cuerpo de la notificación: enfocar o abrir la nota
  const targetUrl = targetFile ? `/?file=${encodeURIComponent(targetFile)}` : '/';
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if (client.url.startsWith(self.location.origin) && 'focus' in client) {
          client.focus();
          if (targetFile) {
            client.postMessage({ type: 'OPEN_NOTE', file: targetFile });
          }
          return;
        }
      }
      return clients.openWindow(targetUrl);
    })
  );
});