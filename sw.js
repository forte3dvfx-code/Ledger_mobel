/* Guarda a app (não os dados) no telemóvel. Mudar VERSION a cada alteração dos ficheiros.
   Cópia guardada primeiro: a app abre sempre a partir do telemóvel, mesmo que o site deixe de existir.
   Versões novas: o browser verifica este ficheiro quando há rede (ou ao tocar em "Procurar atualização");
   se VERSION mudou, instala a nova cópia e a app avisa para recarregar. */
const VERSION = 'ledger-movel-v9';
const SHELL = ['./', 'index.html', 'app.css', 'themes.css', 'look.js', 'app.js', 'manifest.json',
  'icons/icon-192.png', 'icons/icon-512.png', 'icons/maskable-512.png'];

const SHELL_PATHS = new Set(SHELL.map((u) => new URL(u, self.location).pathname));

self.addEventListener('install', (e) => {
  // cache: 'reload' para não instalar ficheiros antigos da cache HTTP
  e.waitUntil(caches.open(VERSION)
    .then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: 'reload' }))))
    .then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  e.respondWith(caches.open(VERSION).then(async (c) => {
    const hit = (await c.match(e.request, { ignoreSearch: true }))
      || (e.request.mode === 'navigate' ? await c.match('index.html') : undefined);
    if (hit) return hit;
    try {
      const res = await fetch(e.request);
      // só guarda os ficheiros da app (nunca outros ficheiros que existam no site)
      if (res.ok && SHELL_PATHS.has(url.pathname)) c.put(e.request, res.clone());
      return res;
    } catch (err) {
      return new Response('Sem ligação.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
  }));
});
