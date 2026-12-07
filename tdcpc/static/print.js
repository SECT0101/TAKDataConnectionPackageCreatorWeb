// SPDX-License-Identifier: AGPL-3.0-or-later
// Printable onboarding cards; the page that opened this window hands over the cards.
(function () {
  const cards = (window.opener && window.opener.tdcpcCards) || [];
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const sheet = document.getElementById('sheet');
  for (const c of cards) {
    const card = el('div', 'card');
    const top = el('div', 'top');
    top.append(el('span', 'cs', c.callsign || ''), el('span', 'team', [c.team, c.role].filter(Boolean).join(' / ')));
    card.append(top);
    if (c.incident) card.append(el('div', 'inc', c.incident));
    const qrs = el('div', 'qrs');
    for (const [svg, label] of [[c.link.qrAtak, 'Android: scan in ATAK'], [c.link.qrUrl, 'iPhone: scan with the camera']]) {
      const f = el('figure'), q = el('div', 'qr');
      q.innerHTML = svg;   // SVG made by TDCPC Web's server
      f.append(q, el('figcaption', null, label));
      qrs.append(f);
    }
    card.append(qrs, el('div', 'addr', c.link.short));
    const ol = el('ol');
    for (const t of ['ATAK: scan the left code in ATAK and tap Import.',
                     'iTAK: scan the right code with the camera, open the download and share it to iTAK.',
                     'No camera: type the address in a browser and open the file with ATAK or iTAK.']) ol.append(el('li', null, t));
    card.append(ol);
    const until = new Date(c.link.expiresAt * 1000).toLocaleString();
    card.append(el('div', 'small', 'Works ' + c.link.maxUses + ' time' + (c.link.maxUses === 1 ? '' : 's') + ', until ' + until + '. Do not share it.'));
    sheet.append(card);
  }
  document.getElementById('count').textContent = cards.length + ' card' + (cards.length === 1 ? '' : 's') + '. Each QR code works only for its number of downloads and time.';
  document.getElementById('print').addEventListener('click', () => window.print());
})();
