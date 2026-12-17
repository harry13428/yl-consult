/* 密碼鎖：本頁內容是加密的（AES-256-GCM，金鑰由密碼經 PBKDF2 推導），輸入正確密碼才在瀏覽器裡解開。
   解開後把金鑰存在這台電腦（localStorage＋Cache），之後換頁不用再輸入；錄音由 sw.js 邊下載邊解密。 */
(async () => {
  const me = document.currentScript, ROOT = me.dataset.root || '';
  const SALT = me.dataset.salt, ITER = +me.dataset.iter, API = me.dataset.api;
  const log = (ev, t) => { try { fetch(API, { method: 'POST', body: JSON.stringify({ a: 'log', ev, t, ua: navigator.userAgent, name: localStorage.getItem('yl_name') || '', page: location.pathname.split('/').slice(-2).join('/') }) }); } catch (e) {} };
  const te = new TextEncoder(), td = new TextDecoder();
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const tob64 = u => btoa(String.fromCharCode(...new Uint8Array(u)));
  const hex = u => [...new Uint8Array(u)].map(x => x.toString(16).padStart(2, '0')).join('');
  const LS = 'yl_lock_' + SALT.slice(0, 8);
  const scope = new URL(ROOT || './', location.href).href;
  const gate = document.getElementById('gate'), form = gate.querySelector('form'),
        inp = gate.querySelector('input'), err = gate.querySelector('.err'), btn = gate.querySelector('button');

  async function derive(pw) {
    const base = await crypto.subtle.importKey('raw', te.encode(pw.normalize('NFC').trim()), 'PBKDF2', false, ['deriveBits']);
    return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(SALT), iterations: ITER }, base, 256);
  }
  async function decrypt(raw) {
    const k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const b = b64(document.getElementById('enc').textContent.trim());
    return td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, k, b.slice(12)));
  }
  async function audioReady(raw) {           // 讓 sw.js 拿到金鑰，錄音才能播放
    if (!('serviceWorker' in navigator)) return;
    try {
      const c = await caches.open('yl-lock');
      await c.put(new URL('__yl_key', scope).href, new Response(raw));
      await navigator.serviceWorker.register(ROOT + 'sw.js', { scope });
      if (!navigator.serviceWorker.controller)
        await Promise.race([new Promise(r => navigator.serviceWorker.addEventListener('controllerchange', r, { once: true })),
                            new Promise(r => setTimeout(r, 4000))]);
    } catch (e) {}
  }
  async function show(raw, tok) {
    let html = await decrypt(raw);
    await audioReady(raw);
    html = html.replace('<!--YL_CFG-->', `<script>window.YL_TOKEN=${JSON.stringify(tok)};</script>`);
    document.open(); document.write(html); document.close();
    if (location.hash) setTimeout(() => { const el = document.getElementById(decodeURIComponent(location.hash.slice(1))); if (el) el.scrollIntoView(); }, 50);
  }
  const saved = (() => { try { return JSON.parse(localStorage.getItem(LS) || 'null'); } catch (e) { return null; } })();
  if (saved) {
    try { if (!sessionStorage.getItem('yl_seen')) { sessionStorage.setItem('yl_seen', '1'); log('visit', saved.t); }
          await show(b64(saved.k), saved.t); return; } catch (e) { localStorage.removeItem(LS); }
  }
  gate.hidden = false; inp.focus();
  let ime = false;                          // 中文輸入法選字時按的 Enter 不算送出
  inp.addEventListener('compositionstart', () => ime = true);
  inp.addEventListener('compositionend', () => setTimeout(() => ime = false, 80));
  inp.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.isComposing || e.keyCode === 229 || ime)) e.preventDefault(); });
  form.addEventListener('submit', async e => {
    e.preventDefault(); if (ime) return; err.textContent = ''; btn.disabled = true; btn.textContent = '解鎖中…';
    const pw = inp.value;
    try {
      const raw = await derive(pw);
      await decrypt(raw);                     // 密碼錯會在這裡失敗
      const tok = hex(await crypto.subtle.digest('SHA-256', te.encode('yl-api|' + pw.normalize('NFC').trim())));
      localStorage.setItem(LS, JSON.stringify({ k: tob64(raw), t: tok }));
      sessionStorage.setItem('yl_seen', '1'); log('ok', tok);
      await show(raw, tok);
    } catch (e2) {
      err.textContent = '密碼不對，請再試一次'; log('bad', '');
      btn.disabled = false; btn.textContent = '進入'; inp.select();
    }
  });
})();
