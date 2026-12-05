// Clearing Turn offline support: the app and question banks keep working without signal;
// grades are queued on the device and upload when the connection returns.
const V = "ct-3.2";
const CORE = ["./", "index.html", "config.js", "manifest.webmanifest", "airports.json", "r1.json", "r2.json", "r3.json", "r4.json", "r5.json", "r6.json", "flight.json", "syllabus-default-ppl.json", "topics-ppl.json", "aircraft-templates.json", "ckr-flight.json", "quicknotes.json", "practice-ppl.json", "icon-192.png", "icon-512.png", "apple-touch-icon.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(V).then(c => c.addAll(CORE)).then(() => self.skipWaiting())); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.pathname.startsWith("/wx/") || u.hostname.endsWith("supabase.co") || u.hostname === "aviationweather.gov") return;
  const page = e.request.mode === "navigate" || /\/(index\.html|[^/]+\.js)?$/.test(u.pathname);
  if (page) { // network first (the page and every script), so updates show up right away
    e.respondWith(fetch(e.request).then(r => { const c = r.clone(); caches.open(V).then(x => x.put(e.request, c)); return r; }).catch(() => caches.match(e.request).then(r => r || (e.request.mode === "navigate" ? caches.match("index.html") : Response.error()))));
    return;
  }
  e.respondWith(caches.match(e.request).then(hit => hit || fetch(e.request).then(r => { if (r.ok && (u.origin === location.origin || u.hostname === "cdn.jsdelivr.net" || u.hostname.endsWith("gstatic.com") || u.hostname.endsWith("googleapis.com"))) { const c = r.clone(); caches.open(V).then(x => x.put(e.request, c)); } return r; })));
});
