// SPDX-License-Identifier: AGPL-3.0-or-later
// Check-in kiosk: a responder types name and callsign and gets their own QR code. Opens on its own
// secret link (/kiosk#<id>) with nobody signed in; the secret goes in the request body, never the
// address. The server counts the people and stops the kiosk at its limit or time.
(function () {
  const $ = s => document.querySelector(s);
  const kid = location.hash.slice(1);
  let timer = null, left = 0;
  async function call(method, path, body) {
    const r = await fetch(path, { method, headers: { 'Content-Type': 'application/json', 'X-TDCPC': '1' }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error((d.errors || ['The server answered ' + r.status]).join(' '));
    return d;
  }
  function show(which) { for (const id of ['k-form', 'k-result', 'k-stopped']) $('#' + id).hidden = id !== which; }
  async function info(keepScreen) {
    try {
      const d = await call('POST', '/kiosk/api/info', { kiosk: kid });
      $('#k-sub').textContent = d.presetName + (d.live ? ' · ' + d.left + ' check-in' + (d.left === 1 ? '' : 's') + ' left' : '');
      if (!d.live && !keepScreen) show('k-stopped');
      return d.live;
    } catch (e) { $('#k-sub').textContent = e.message; if (!keepScreen) show('k-stopped'); return false; }
  }
  function reset() {
    clearInterval(timer);
    $('#k-name').value = ''; $('#k-callsign').value = ''; $('#k-status').textContent = '';
    for (const q of ['#k-qr-atak', '#k-qr-ios']) $(q).replaceChildren();
    info().then(live => { if (live) { show('k-form'); $('#k-name').focus(); } });
  }
  async function go() {
    const btn = $('#k-go'), st = $('#k-status');
    btn.disabled = true; st.className = 'status'; st.textContent = 'Making your connection...';
    try {
      const r = await call('POST', '/kiosk/api/onboard', { kiosk: kid, name: $('#k-name').value, callsign: $('#k-callsign').value });
      $('#k-cs').textContent = r.callsign;
      $('#k-qr-atak').innerHTML = r.link.qrAtak;   // SVG made by TDCPC Web's server
      $('#k-qr-ios').innerHTML = r.link.qrUrl;
      $('#k-addr').textContent = r.link.short;
      show('k-result');
      info(true);   // the count of check-ins left, now one fewer (the QR codes stay on screen)
      let secs = 180;
      const tick = () => { $('#k-timer').textContent = 'This screen clears in ' + secs + ' s.'; if (secs-- <= 0) reset(); };
      tick(); timer = setInterval(tick, 1000);
    } catch (e) { st.className = 'status bad'; st.textContent = e.message; }
    btn.disabled = false;
  }
  $('#k-go').addEventListener('click', go);
  $('#k-callsign').addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
  $('#k-next').addEventListener('click', reset);
  if (!kid) { show('k-stopped'); return; }
  reset();
})();
