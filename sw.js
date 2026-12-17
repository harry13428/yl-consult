/* 錄音解密：網頁要 a/<代號>.mp3 時，改抓加密檔 a/<代號>.bin，用 lock.js 存下的金鑰解開再交給播放器（支援拖拉進度的分段讀取） */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
let KEY = null;
const plain = new Map();
async function key() {
  if (KEY) return KEY;
  const c = await caches.open('yl-lock');
  const r = await c.match(new URL('__yl_key', self.registration.scope).href);
  if (!r) return null;
  KEY = await crypto.subtle.importKey('raw', await r.arrayBuffer(), 'AES-GCM', false, ['decrypt']);
  return KEY;
}
self.addEventListener('message', e => { if (e.data === 'yl-relock') { KEY = null; plain.clear(); } });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url), m = u.pathname.match(/\/a\/(t[0-9a-f]+)\.mp3$/);
  if (m && u.href.startsWith(self.registration.scope)) e.respondWith(serve(e.request, u, m[1]));
});
async function serve(req, u, k) {
  let buf = plain.get(k);
  if (!buf) {
    const kk = await key();
    if (!kk) return new Response('locked', { status: 403 });
    const r = await fetch(u.href.replace(/\.mp3$/, '.bin'));
    if (!r.ok) return new Response('missing', { status: 404 });
    const b = new Uint8Array(await r.arrayBuffer());
    buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, kk, b.slice(12));
    plain.set(k, buf);
    if (plain.size > 8) plain.delete(plain.keys().next().value);
  }
  const total = buf.byteLength, range = req.headers.get('range');
  const h = { 'Content-Type': 'audio/mpeg', 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store' };
  if (range) {
    const mm = /bytes=(\d*)-(\d*)/.exec(range) || [];
    let s = mm[1] ? +mm[1] : 0, end = mm[2] ? +mm[2] : total - 1;
    if (!mm[1] && mm[2]) { s = Math.max(0, total - +mm[2]); end = total - 1; }
    end = Math.min(end, total - 1);
    return new Response(buf.slice(s, end + 1), { status: 206, headers: { ...h, 'Content-Range': `bytes ${s}-${end}/${total}`, 'Content-Length': String(end - s + 1) } });
  }
  return new Response(buf, { headers: { ...h, 'Content-Length': String(total) } });
}
