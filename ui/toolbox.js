/* LinkTest - the Internet and Toolbox tabs (loaded after tools.js; talks to inettools.py / toolbox.py) */
'use strict';

const kvHtml = rows => rows.filter(r => r && r[1] != null && r[1] !== '' && !(Array.isArray(r[1]) && !r[1].length))
  .map(([k, v, mono]) => `<div class="k">${esc(k)}</div><div class="${mono ? 'mono' : ''}">${Array.isArray(v) ? v.map(esc).join('<br>') : esc(v)}</div>`).join('');
const fmtDate = ts => ts ? new Date(ts * 1000).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' }) : '';
const tbWhen = ts => new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
const fmtMbps = v => v == null ? '—' : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
function tbError(id, msg) { const el = $(id); el.textContent = msg || ''; el.classList.toggle('hidden', !msg); }
function tbNote(el, level, title, text) {
  el.className = 'tb-note ' + level;
  el.innerHTML = `<b>${esc(title)}</b>${text ? `<span>${esc(text)}</span>` : ''}`;
}
async function tbBusy(btn, fn) {
  const label = btn.textContent; btn.disabled = true; btn.textContent = 'Working…';
  try { return await fn(); } finally { btn.disabled = false; btn.textContent = label; }
}

/* ------------------------------------------------------------------------ */
/* Internet speed test                                                      */
/* ------------------------------------------------------------------------ */
const IN = { timer: null, state: null, loaded: false };

function inetTiles(v) {
  const tile = (k, val, unit, cls = '') => `<div class="tile ${cls}"><div class="k">${k}</div><div class="v">${val}${unit ? `<small>${unit}</small>` : ''}</div></div>`;
  $('#inetTiles').innerHTML = tile('Download', fmtMbps(v.down), 'Mbit/s') + tile('Upload', fmtMbps(v.up), 'Mbit/s') +
    tile('Delay', v.ping == null ? '—' : v.ping.toFixed(0), 'ms') + tile('Jitter', v.jitter == null ? '—' : v.jitter.toFixed(1), 'ms');
}

function inetRender() {
  const st = IN.state; if (!st) return;
  const live = st.live || {}, last = st.last, running = st.running;
  $('#inetGo').textContent = running ? 'Stop' : 'Start test';
  if (document.activeElement !== $('#inetSchedule')) $('#inetSchedule').value = String(st.scheduleMin || 0);
  $('#inetNext').classList.toggle('hidden', !st.scheduleMin);
  if (st.scheduleMin) $('#inetNext').textContent = `Repeating by itself while LinkTest is open (also in the tray). Next test around ${new Date(st.nextAt * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. Each test moves real data.`;
  $('#inetGo').classList.toggle('stop', running);
  $('#inetProgress').classList.toggle('hidden', !running);
  if (running) {
    const names = { starting: 'Starting…', connecting: 'Finding a test server…', latency: 'Measuring the delay…', download: 'Download', upload: 'Upload' };
    const speed = (live.phase === 'download' || live.phase === 'upload') && live.mbps != null ? `: ${fmtMbps(live.mbps)} Mbit/s` : '';
    $('#inetPhase').className = 'msg'; $('#inetPhase').textContent = (names[live.phase] || 'Working…') + speed;
    const part = live.phase === 'download' ? 0.1 + 0.45 * (live.progress || 0) : live.phase === 'upload' ? 0.55 + 0.45 * (live.progress || 0) : 0.05;
    $('#inetBar').style.width = Math.round(part * 100) + '%';
    inetTiles({ down: live.phase === 'download' ? live.mbps : live.down, up: live.phase === 'upload' ? live.mbps : live.up, ping: live.ping, jitter: live.jitter });
    $('#inetVerdict').classList.add('hidden'); tbError('#inetError', '');
  } else if (last) {
    tbError('#inetError', last.error || '');
    if (!last.error) inetTiles(last);
    const v = last.verdict;
    $('#inetVerdict').classList.toggle('hidden', !v);
    if (v) {
      $('#inetIcon').className = 'verdict-icon ' + ({ good: '', ok: 'info', warn: 'warn', bad: 'bad' }[v.level] || '');
      $('#inetIcon').textContent = v.level === 'bad' ? '!' : v.level === 'warn' ? '!' : '✓';
      $('#inetHead').textContent = `${fmtMbps(last.down)} Mbit/s down, ${fmtMbps(last.up)} up`;
      $('#inetNotes').textContent = [v.text].concat(v.notes || []).join(' ');
    }
    $('#inetMeta').textContent = last.error ? '' : `Measured ${tbWhen(last.ts)} against Cloudflare${last.server ? ` (${last.server})` : ''}` +
      (last.ip ? `, from public address ${last.ip}` : '') + '.' + (last.proxied ? ' Your computer reaches the internet through a proxy, so the delay shown includes it.' : '') +
      (last.cancelled ? ' The test was stopped early.' : '');
  } else if (!$('#inetTiles').innerHTML) inetTiles({});
  inetHistory(st.history || []);
}

function inetHistory(hist) {
  $('#inetHistSum').textContent = hist.length ? `${hist.length} test${hist.length === 1 ? '' : 's'}` : 'none yet';
  const rows = hist.slice().reverse().slice(0, 100);
  $('#inetTable tbody').innerHTML = rows.map(r => `<tr><td>${esc(tbWhen(r.ts))}${r.source === 'schedule' ? ' <span class="sub">scheduled</span>' : ''}</td><td>${fmtMbps(r.down)} Mbit/s</td><td>${fmtMbps(r.up)} Mbit/s</td><td>${r.ping == null ? '—' : r.ping.toFixed(0) + ' ms'}</td><td>${r.jitter == null ? '—' : r.jitter.toFixed(1) + ' ms'}</td><td>${esc(r.server || '')}</td></tr>`).join('') ||
    '<tr class="dim"><td colspan="6">Run a test and it is remembered here.</td></tr>';
  inetChart(hist.slice(-120));
}

function inetChart(hist) {
  const c = $('#inetChart'); if (!c || c.offsetParent === null) return;
  const dpr = window.devicePixelRatio || 1, W = c.clientWidth, H = 150;
  c.width = Math.round(W * dpr); c.height = Math.round(H * dpr); c.style.height = H + 'px';
  const ctx = c.getContext('2d'); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
  const padL = 46, padB = 20, padT = 8, padR = 8;
  ctx.font = '11px sans-serif'; ctx.fillStyle = cssVar('--soft'); ctx.strokeStyle = cssVar('--line'); ctx.lineWidth = 1;
  if (hist.length < 2) { ctx.textAlign = 'center'; ctx.fillText(hist.length ? 'One more test and a chart appears here.' : 'Results over time appear here.', W / 2, H / 2); return; }
  const max = Math.max(1, ...hist.map(h => Math.max(h.down || 0, h.up || 0))) * 1.1;
  const x = i => padL + (W - padL - padR) * i / (hist.length - 1), y = v => padT + (H - padT - padB) * (1 - v / max);
  ctx.textAlign = 'right';
  for (let i = 0; i <= 3; i++) { const v = max * i / 3; ctx.beginPath(); ctx.moveTo(padL, y(v)); ctx.lineTo(W - padR, y(v)); ctx.stroke(); ctx.fillText(fmtMbps(v), padL - 6, y(v) + 4); }
  ctx.textAlign = 'left'; ctx.fillText(tbWhen(hist[0].ts), padL, H - 5); ctx.textAlign = 'right'; ctx.fillText(tbWhen(hist[hist.length - 1].ts), W - padR, H - 5);
  for (const [key, col] of [['down', '--accent'], ['up', '--reverse']]) {
    ctx.strokeStyle = cssVar(col); ctx.fillStyle = cssVar(col); ctx.lineWidth = 2; ctx.lineJoin = 'round'; ctx.beginPath();
    hist.forEach((h, i) => { if (i) ctx.lineTo(x(i), y(h[key] || 0)); else ctx.moveTo(x(i), y(h[key] || 0)); });
    ctx.stroke();
    if (hist.length <= 40) hist.forEach((h, i) => { ctx.beginPath(); ctx.arc(x(i), y(h[key] || 0), 2.5, 0, 7); ctx.fill(); });
  }
}

async function inetPoll() {
  const st = await api('/api/inet/state');
  if (st.error) return;
  IN.state = st; inetRender();
  if (!st.running && IN.timer) { clearInterval(IN.timer); IN.timer = null; }
  if (st.running && !IN.timer) IN.timer = setInterval(inetPoll, 300);
}

function wireInternet() {
  $('#inetGo').onclick = async () => {
    const running = IN.state && IN.state.running;
    const r = await api(running ? '/api/inet/stop' : '/api/inet/start', {});
    if (r.error) toast(r.error);
    inetPoll();
  };
  $('#inetClear').onclick = async () => { if (confirm('Forget all past internet tests?')) { await api('/api/inet/clear', {}); inetPoll(); } };
  $('#inetCsv').onclick = () => {
    const rows = (IN.state && IN.state.history) || [];
    const csv = 'time,download_mbps,upload_mbps,delay_ms,jitter_ms,server,source\n' + rows.map(r => [new Date(r.ts * 1000).toISOString(), r.down, r.up, r.ping ?? '', r.jitter ?? '', r.server || '', r.source || ''].join(',')).join('\n') + '\n';
    download('internet-speed.csv', csv, 'text/csv');
  };
  $('#connRefresh').onclick = () => connLoad(true);
  $('#connCopy').onclick = () => copyText(CONN.text || '', 'Copied. Paste it into your ticket or e-mail.');
  window.addEventListener('resize', () => { if (T.tab === 'internet' && IN.state) inetChart((IN.state.history || []).slice(-120)); });
}

/* ------------------------------------------------------------------------ */
/* This connection                                                          */
/* ------------------------------------------------------------------------ */
const CONN = { loaded: false, text: '' };

async function connLoad(force) {
  if (CONN.loaded && !force) return;
  CONN.loaded = true;
  $('#connKv').innerHTML = '<div class="k">Reading…</div><div></div>';
  const d = await api('/api/conninfo');
  if (d.error) { $('#connKv').innerHTML = `<div class="k">Problem</div><div>${esc(d.error)}</div>`; return; }
  const i = d.interface || {}, pub = d.public || {}, dh = d.dhcp;
  const rows = [
    ['Computer name', d.hostname],
    ['Public address', pub.error ? pub.error : pub.ip ? pub.ip + (pub.country ? ` (${pub.country})` : '') : null, !pub.error],
    ['Internet provider', pub.provider], ['Provider network', pub.range ? `${pub.network || ''} ${pub.range}`.trim() : null, true],
    ['Network adapter', i.name], ['This computer\'s address', i.ip ? `${i.ip}/${i.prefix}` + (i.assumed ? ' (size assumed)' : '') : null, true],
    ['Subnet mask', i.mask, true], ['Router (gateway)', i.gateway, true], ['Hardware (MAC) address', i.mac, true],
    ['Name servers (DNS)', d.dnsServers, true],
    ['Address from', dh ? (dh.dhcp ? `DHCP server ${dh.server || 'unknown'}` : 'set by hand (static)') : null],
    ['Lease', dh && dh.dhcp && dh.expires ? `obtained ${tbWhen(dh.obtained)}, expires ${tbWhen(dh.expires)}` : null],
    ['Route to the internet', d.nat && d.nat.hops && d.nat.hops.length ? d.nat.hops.map((h, n) => `${n + 1}. ${h || 'no answer'}`) : null, true],
  ];
  $('#connKv').innerHTML = kvHtml(rows);
  const nat = d.nat, box = $('#connNat');
  box.classList.toggle('hidden', !nat);
  if (nat) tbNote(box, nat.level === 'warn' ? 'warn' : nat.level === 'good' ? 'good' : 'info', nat.level === 'warn' ? 'Worth knowing' : 'Connection type', nat.text);
  $('#connSum').textContent = [pub.ip, pub.provider].filter(Boolean).join(' · ');
  CONN.text = 'LinkTest connection report, ' + new Date().toLocaleString() + '\n' +
    rows.filter(r => r[1] != null && r[1] !== '' && !(Array.isArray(r[1]) && !r[1].length)).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('\n') +
    (nat ? `\nNAT check: ${nat.text}` : '') + '\n';
}

/* ------------------------------------------------------------------------ */
/* Toolbox: port checker, certificate, subnet, whois                        */
/* ------------------------------------------------------------------------ */
const TB = { proto: 'tcp' };

async function tbPort() {
  tbError('#tbPortError', '');
  const r = await tbBusy($('#tbPortGo'), () => api('/api/tool/port', { host: $('#tbPortHost').value, ports: $('#tbPortPorts').value, proto: TB.proto }));
  if (r.error) { tbError('#tbPortError', r.error); $('#tbPortWrap').classList.add('hidden'); return; }
  const word = { open: ['Open', 'pill-good'], closed: ['Closed', 'pill-bad'], filtered: ['No answer', 'pill-warn'], unknown: ['Open or blocked', 'pill-muted'], error: ['Error', 'pill-bad'] };
  $('#tbPortTable tbody').innerHTML = r.rows.map(x => `<tr><td class="mono">${x.port}${r.proto === 'both' ? '/' + x.proto : ''}${x.service ? `<span class="sub">${esc(x.service)}</span>` : ''}</td><td><span class="pill ${word[x.state][1]}">${word[x.state][0]}</span></td><td>${esc(x.detail)}</td></tr>`).join('');
  $('#tbPortWrap').classList.remove('hidden');
  $('#tbPortNote').textContent = `${r.proto === 'both' ? 'TCP and UDP' : r.proto.toUpperCase()} to ${r.host}${r.host !== r.ip ? ` (${r.ip})` : ''}, tested from this computer.` +
    (r.proto !== 'tcp' ? ' UDP has no handshake: only a reply proves a port is open, and silence can mean open or blocked.' : '');
}

async function tbCert() {
  tbError('#tbCertError', '');
  const r = await tbBusy($('#tbCertGo'), () => api('/api/tool/cert', { target: $('#tbCertHost').value }));
  $('#tbCertOut').classList.toggle('hidden', !!r.error);
  if (r.error) { tbError('#tbCertError', r.error); return; }
  $('#tbCertIcon').className = 'verdict-icon ' + (r.level === 'good' ? '' : r.level);
  $('#tbCertIcon').textContent = r.level === 'good' ? '✓' : '!';
  $('#tbCertHead').textContent = r.verdict;
  $('#tbCertSub').textContent = `${r.host}:${r.port}` + (r.tlsNote ? '. ' + r.tlsNote : '');
  $('#tbCertKv').innerHTML = kvHtml([
    ['Issued to', r.subject], ['Also valid for', (r.names || []).filter(n => n !== r.subject).slice(0, 30)],
    ['Issued by', r.issuer], ['Valid from', fmtDate(r.notBefore)],
    ['Valid until', r.notAfter ? `${fmtDate(r.notAfter)}${r.daysLeft != null ? ` (${r.daysLeft < 0 ? 'expired' : r.daysLeft + ' days left'})` : ''}` : null],
    ['Key', r.key], ['Signature', r.sigAlg], ['Connection', [r.tls, r.cipher].filter(Boolean).join(', ')],
    ['Server address', r.ip, true], ['Serial number', r.serial, true], ['SHA-256 fingerprint', r.fingerprint, true],
  ]);
}

async function tbSubnet() {
  tbError('#tbSubnetError', '');
  const r = await api('/api/tool/subnet', { text: $('#tbSubnetIn').value, other: $('#tbSubnetOther').value });
  const same = $('#tbSubnetSame');
  if (r.error) { tbError('#tbSubnetError', r.error); $('#tbSubnetKv').innerHTML = ''; same.classList.add('hidden'); return; }
  same.classList.toggle('hidden', !r.other);
  if (r.other) tbNote(same, r.other.same ? 'good' : 'warn', r.other.same ? 'Same network' : 'Different networks', r.other.text);
  const n = v => Number(v).toLocaleString();
  $('#tbSubnetKv').innerHTML = kvHtml([
    ['Network', r.network, true], ['Subnet mask', `${r.mask}  (/${r.prefix})`, true], ['Usable addresses', `${r.first} to ${r.last}  (${n(r.usable)})`, true],
    ['Broadcast address', r.broadcast, true], ['Wildcard mask', r.wildcard, true], ['Addresses in total', n(r.addresses)],
    [`${r.address} is`, `${r.role}; ${r.kind}`], ['Split in two', r.halves, true],
  ]);
}

async function tbWhois() {
  tbError('#tbWhoisError', ''); $('#tbWhoisSum').textContent = ''; $('#tbWhoisKv').innerHTML = '';
  const r = await tbBusy($('#tbWhoisGo'), () => api('/api/whois', { q: $('#tbWhoisIn').value }));
  if (r.error) { tbError('#tbWhoisError', r.error); return; }
  $('#tbWhoisSum').textContent = r.summary || '';
  if (r.private || r.notFound) return;
  const ev = r.events || {};
  const people = (r.contacts || []).filter(c => c.fn || c.org).slice(0, 5).map(c => `${c.fn || c.org}${c.roles && c.roles.length ? ` (${c.roles.join(', ')})` : ''}${c.email ? `, ${c.email}` : ''}`);
  $('#tbWhoisKv').innerHTML = kvHtml(r.kind === 'ip' ? [
    ['Owner', r.owner], ['Network name', r.name], ['Range', r.range, true], ['As CIDR', r.cidr, true], ['Country', r.country], ['Type', r.type],
    ['Registered', ev.registration], ['Last changed', ev['last changed']], ['Report abuse to', r.abuse], ['Contacts', people], ['Registry', r.source],
  ] : [
    ['Domain', r.name], ['Registrar', r.registrar], ['Owner', r.owner], ['Registered', r.registered], ['Expires', r.expires], ['Last changed', ev['last changed']],
    ['Name servers', r.nameservers, true], ['Status', (r.status || []).join(', ')], ['Report abuse to', r.abuse], ['Contacts', people], ['Registry', r.source],
  ]);
}

function wireToolbox() {
  $$('#tbPortProto button').forEach(b => b.onclick = () => { TB.proto = b.dataset.v; $$('#tbPortProto button').forEach(x => x.classList.toggle('on', x === b)); api('/api/settings', { patch: { portCheckProto: TB.proto } }); });
  $('#tbPortGo').onclick = tbPort;
  $('#tbCertGo').onclick = tbCert;
  $('#tbSubnetGo').onclick = tbSubnet;
  $('#tbWhoisGo').onclick = tbWhois;
  ENTER_MAP.push(['#tbPortHost,#tbPortPorts', '#tbPortGo'], ['#tbCertHost', '#tbCertGo'], ['#tbSubnetIn,#tbSubnetOther', '#tbSubnetGo'], ['#tbWhoisIn', '#tbWhoisGo']);
}

/* ------------------------------------------------------------------------ */
/* Toolbox: Wake-on-LAN, DHCP check                                         */
/* ------------------------------------------------------------------------ */
function tbWakeSaved(list) {
  const box = $('#tbWakeSaved');
  box.innerHTML = (list || []).length ? '<div class="hint" style="margin-bottom:4px">Remembered computers</div>' + list.map(w =>
    `<div class="row wrap" data-mac="${esc(w.mac)}" style="margin:3px 0"><span style="min-width:150px;font-weight:600">${esc(w.name || 'Unnamed')}</span><span class="mono" style="min-width:140px">${esc(w.mac)}</span><button class="btn small" data-a="wake">Wake</button><button class="btn small ghost" data-a="forget">Forget</button></div>`).join('') : '';
}

async function tbWake(mac, name, remember) {
  tbError('#tbWakeError', '');
  const r = await api('/api/tool/wake', { mac, name, remember, target: $('#tbWakeTarget').value });
  const note = $('#tbWakeNote');
  if (r.error) { tbError('#tbWakeError', r.error); note.classList.add('hidden'); return; }
  tbNote(note, 'good', `Wake-up signal sent to ${r.mac}`, `Sent on ${r.sentTo.join(', ')}. Give it up to a minute to start; LinkTest cannot see whether it worked, so use Watch in the Scan tab or the Ping monitor to check.`);
  tbWakeSaved(r.saved);
}

function tbWakeFrom(h) {       // from a row in the Scan tab
  showTab('toolbox');
  const card = $('[data-collapse="tb.wake"]'); card.classList.remove('collapsed');
  $('#tbWakeMac').value = h.mac || ''; $('#tbWakeName').value = h.hostname ? h.hostname.split('.')[0] : (h.vendor || h.ip || '');
  card.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function tbDhcp() {
  tbError('#tbDhcpError', '');
  const btn = $('#tbDhcpGo'), label = btn.textContent; btn.disabled = true; btn.textContent = 'Listening for 4 seconds…';
  const r = await api('/api/tool/dhcp', {});
  btn.disabled = false; btn.textContent = label;
  const note = $('#tbDhcpNote'), wrap = $('#tbDhcpWrap');
  if (r.error) { tbError('#tbDhcpError', r.error); note.classList.add('hidden'); wrap.classList.add('hidden'); return; }
  tbNote(note, r.level, r.level === 'bad' ? 'More than one DHCP server' : r.level === 'good' ? 'All good' : 'No answer', r.text);
  wrap.classList.toggle('hidden', !r.servers.length);
  const lease = s => s == null ? '' : s >= 86400 ? `${+(s / 86400).toFixed(1)} days` : s >= 3600 ? `${+(s / 3600).toFixed(1)} hours` : `${Math.round(s / 60)} min`;
  $('#tbDhcpTable tbody').innerHTML = r.servers.map(s => `<tr><td class="mono">${esc(s.server || s.from)}${s.serverMac ? `<span class="sub">${esc(s.serverMac)}${s.vendor ? ' · ' + esc(s.vendor) : ''}</span>` : ''}</td><td class="mono">${esc(s.offered)}${s.mask ? `<span class="sub">mask ${esc(s.mask)}</span>` : ''}</td><td class="mono">${esc(s.router || '')}</td><td class="mono">${(s.dns || []).map(esc).join('<br>')}</td><td>${lease(s.leaseSeconds)}${s.domain ? `<span class="sub">${esc(s.domain)}</span>` : ''}</td></tr>`).join('');
}

function wireStageC() {
  $('#tbWakeGo').onclick = () => tbWake($('#tbWakeMac').value, $('#tbWakeName').value, true);
  $('#tbWakeSaved').addEventListener('click', async ev => {
    const b = ev.target.closest('button[data-a]'); if (!b) return;
    const row = b.closest('[data-mac]'), mac = row.dataset.mac;
    if (b.dataset.a === 'wake') tbWake(mac, row.firstChild.textContent, false);
    else { const r = await api('/api/tool/wake/forget', { mac }); if (!r.error) tbWakeSaved(r.saved); }
  });
  $('#tbDhcpGo').onclick = tbDhcp;
  $('#inetSchedule').onchange = async e => {
    const r = await api('/api/inet/schedule', { minutes: +e.target.value });
    if (r.error) toast(r.error); else { IN.state = r; inetRender(); if (+e.target.value) toast('LinkTest will repeat the test while it is open, also in the tray.'); }
  };
  ENTER_MAP.push(['#tbWakeMac,#tbWakeName,#tbWakeTarget', '#tbWakeGo']);
}

/* ------------------------------------------------------------------------ */
/* Scan tab: what changed since the last scan of this range                 */
/* ------------------------------------------------------------------------ */
function scanChangeSet(d) {
  const who = x => `<span class="mono">${esc(x.ip)}</span>${x.name ? ' ' + esc(x.name) : ''}${x.vendor ? ` <span class="soft">(${esc(x.vendor)})</span>` : ''}${x.mac ? ` <span class="mono soft">${esc(x.mac)}</span>` : ''}`;
  const block = (cls, title, rows, fmt) => rows.length ? `<div class="tb-note ${cls}" style="margin-top:8px"><b>${title}</b>${rows.map(r => `<span>${fmt(r)}</span>`).join('')}</div>` : '';
  return block('warn', `${d.new.length} new device${d.new.length === 1 ? '' : 's'}`, d.new, who) +
    block('info', `${d.gone.length} no longer answering`, d.gone, who) +
    block('bad', `${d.changed.length} changed`, d.changed, x => `${who(x)}: ${x.what.map(esc).join('; ')}`);
}

async function scanChangesLoad() {
  const rng = ($('#scanRange').value || '').trim();
  const r = await api('/api/scan/changes' + (rng ? '?range=' + encodeURIComponent(rng) : ''));
  const card = $('#scanChangesCard');
  if (r.error || !r.known) { card.classList.add('hidden'); return; }
  card.classList.remove('hidden');
  const d = r.latest;
  if (!d) {
    $('#scanChangesSum').textContent = 'first scan';
    $('#scanChangesWhen').textContent = `This was the first scan of ${r.range} (${r.devices} device${r.devices === 1 ? '' : 's'} answered). Scan it again later and the differences are listed here: new devices, ones that disappeared, changed hardware addresses and ports.`;
    $('#scanChangesBody').innerHTML = ''; $('#scanChangesOlderBox').classList.add('hidden'); return;
  }
  const n = d.new.length + d.gone.length + d.changed.length;
  $('#scanChangesSum').textContent = n ? `${d.new.length} new, ${d.gone.length} gone, ${d.changed.length} changed` : 'nothing changed';
  $('#scanChangesWhen').textContent = `Scan of ${r.range} on ${tbWhen(d.ts)}, compared with the one on ${tbWhen(d.prevTs)}.` + (d.portsCompared ? '' : ' The two scans checked different ports, so ports were not compared.');
  $('#scanChangesBody').innerHTML = n ? scanChangeSet(d) : '<div class="tb-note good"><b>Nothing changed</b><span>The same devices answered, with the same hardware addresses, names and open ports.</span></div>';
  const older = r.sets.slice(1).filter(x => x.new.length + x.gone.length + x.changed.length);
  $('#scanChangesOlderBox').classList.toggle('hidden', !older.length);
  $('#scanChangesOlder').innerHTML = older.slice(0, 15).map(x => `<div class="hint" style="margin-top:10px;font-weight:600">${esc(tbWhen(x.ts))}</div>${scanChangeSet(x)}`).join('');
}

/* ------------------------------------------------------------------------ */
/* Toolbox: link quality, MTU, SNMP viewer                                  */
/* ------------------------------------------------------------------------ */
const QL = { timer: null };
const tbBps = b => b == null ? '' : b >= 1e9 ? (b / 1e9).toFixed(2) + ' Gbit/s' : b >= 1e6 ? (b / 1e6).toFixed(1) + ' Mbit/s' : b >= 1e3 ? (b / 1e3).toFixed(0) + ' kbit/s' : Math.round(b) + ' bit/s';

function qualChart(series) {
  const c = $('#tbQualChart'); if (!c || c.offsetParent === null) return;
  const dpr = window.devicePixelRatio || 1, W = c.clientWidth, H = 70;
  c.width = Math.round(W * dpr); c.height = Math.round(H * dpr); c.style.height = H + 'px';
  const ctx = c.getContext('2d'); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
  if (!series || !series.length) return;
  const max = Math.max(5, ...series.filter(v => v != null)) * 1.15, w = Math.max(1, W / series.length);
  const ok = cssVar('--accent'), bad = cssVar('--bad');
  series.forEach((v, i) => {
    if (v == null) { ctx.fillStyle = bad; ctx.fillRect(i * w, 0, Math.max(1, w - 0.5), H); }
    else { const h = Math.max(1, v / max * (H - 2)); ctx.fillStyle = ok; ctx.fillRect(i * w, H - h, Math.max(1, w - 0.5), h); }
  });
}

async function qualPoll() {
  const st = await api('/api/tool/quality');
  if (st.error) return;
  const run = st.running, live = st.live || {}, L = st.last;
  $('#tbQualGo').textContent = run ? 'Stop' : 'Start'; $('#tbQualGo').classList.toggle('stop', run);
  $('#tbQualProgress').classList.toggle('hidden', !run);
  if (run) {
    $('#tbQualBar').style.width = Math.round((live.progress || 0) * 100) + '%';
    $('#tbQualMsg').textContent = `${live.received || 0} of ${live.sent || 0} answered` + (live.avg != null ? `, about ${live.avg} ms` : '');
    qualChart(live.recent || []); $('#tbQualOut').classList.add('hidden');
  } else {
    if (QL.timer) { clearInterval(QL.timer); QL.timer = null; }
    if (L) {
      $('#tbQualOut').classList.remove('hidden');
      $('#tbQualIcon').className = 'verdict-icon ' + (L.level === 'good' ? '' : L.level); $('#tbQualIcon').textContent = L.level === 'good' ? '✓' : '!';
      $('#tbQualHead').textContent = L.mos != null ? `Call quality ${L.mos.toFixed(1)} out of 4.5` : 'No answer';
      $('#tbQualText').textContent = L.text + (L.cancelled ? ' (Stopped early.)' : '');
      const tile = (k, v, u, cls = '') => `<div class="tile ${cls}"><div class="k">${k}</div><div class="v">${v}${u ? `<small>${u}</small>` : ''}</div></div>`;
      $('#tbQualTiles').innerHTML = tile('Lost', L.lossPct != null ? L.lossPct.toFixed(1) : '—', '%', L.lossPct >= 2 ? 'bad' : L.lossPct >= 0.5 ? 'warn' : 'good') +
        tile('Delay', L.avg ?? '—', 'ms') + tile('Jitter', L.jitter ?? '—', 'ms', L.jitter >= 30 ? 'bad' : L.jitter >= 15 ? 'warn' : '') +
        tile('Slowest 5%', L.p95 ?? '—', 'ms') + tile('Longest gap', L.worstGapMs ?? '—', 'ms') + tile('Out of order', L.outOfOrder ?? '—', '');
      qualChart(L.series || []);
    }
  }
}

async function tbQual() {
  tbError('#tbQualError', '');
  const running = $('#tbQualGo').classList.contains('stop');
  const r = await api(running ? '/api/tool/quality/stop' : '/api/tool/quality/start', { host: $('#tbQualHost').value, seconds: +$('#tbQualSecs').value });
  if (r.error) { tbError('#tbQualError', r.error); return; }
  if (!QL.timer) QL.timer = setInterval(qualPoll, 400);
  qualPoll();
}

async function tbMtu() {
  tbError('#tbMtuError', '');
  const btn = $('#tbMtuGo'); btn.disabled = true; btn.textContent = 'Testing…';
  const r = await api('/api/tool/mtu', { host: $('#tbMtuHost').value });
  btn.disabled = false; btn.textContent = 'Test';
  const note = $('#tbMtuNote');
  if (r.error) { tbError('#tbMtuError', r.error); note.classList.add('hidden'); $('#tbMtuKv').innerHTML = ''; return; }
  tbNote(note, r.level, `Largest packet: ${r.mtu} bytes`, r.text);
  $('#tbMtuKv').innerHTML = kvHtml([['Path MTU', `${r.mtu} bytes`], ['Largest ping payload', `${r.payload} bytes (ping -f -l ${r.payload} on Windows)`, true],
    ['TCP segment size (MSS)', `${r.mss} bytes`], ['Reported by', r.reporter, true], ['Tested towards', r.host !== r.ip ? `${r.host} (${r.ip})` : r.ip, true],
    ['Sizes tried', r.probes.map(p => `${p.mtu}${p.ok ? ' ✓' : ' ✗'}`).join('  '), true]]);
}

const SN = { timer: null, data: null };
function snmpRender() {
  const d = SN.data; if (!d) return;
  const dur = s => s == null ? '' : s >= 86400 ? `${Math.floor(s / 86400)} days ${Math.floor(s % 86400 / 3600)} h` : s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : `${Math.floor(s / 60)} min`;
  $('#tbSnmpKv').innerHTML = kvHtml([['Name', d.name], ['Device', d.descr], ['Location', d.location], ['Contact', d.contact], ['Running for', dur(d.uptimeS)], ['Ports', `${d.up} of ${d.total} up`]]);
  $('#tbSnmpBar').classList.remove('hidden'); $('#tbSnmpWrap').classList.remove('hidden');
  $('#tbSnmpRates').textContent = d.ratesSince ? `Traffic averaged over the last ${Math.round(d.ratesSince)} s.` : 'Press Read again (or tick refresh) to see current traffic.';
  const upOnly = $('#tbSnmpUpOnly').checked, sp = v => v == null ? '' : v >= 1e9 ? +(v / 1e9).toFixed(1) + ' Gbit/s' : v >= 1e6 ? Math.round(v / 1e6) + ' Mbit/s' : Math.round(v / 1e3) + ' kbit/s';
  $('#tbSnmpTable tbody').innerHTML = d.interfaces.filter(r => !upOnly || r.up).map(r =>
    `<tr class="${r.up ? '' : 'dim'}"><td>${esc(r.name || 'port ' + r.index)}${r.alias ? `<span class="sub">${esc(r.alias)}</span>` : ''}${r.mac ? `<span class="sub mono">${esc(r.mac)}</span>` : ''}</td>` +
    `<td><span class="pill ${r.up ? 'pill-good' : r.enabled ? 'pill-muted' : 'pill-bad'}">${r.up ? 'up' : r.enabled ? 'down' : 'disabled'}</span></td><td>${r.up ? sp(r.speed) : ''}</td>` +
    `<td>${tbBps(r.inBps)}</td><td>${tbBps(r.outBps)}</td><td class="${r.errors ? 'h-loss bad' : ''}">${r.errors ? r.errors.toLocaleString() : ''}${r.discards ? `<span class="sub">${r.discards.toLocaleString()} dropped</span>` : ''}</td>` +
    `<td class="soft">${r.inBytes != null ? fmtBytes(r.inBytes) + ' / ' + fmtBytes(r.outBytes) : ''}</td></tr>`).join('');
}
async function tbSnmp(quiet) {
  if (!quiet) tbError('#tbSnmpError', '');
  const r = quiet ? await api('/api/tool/snmp', { host: $('#tbSnmpHost').value, community: $('#tbSnmpComm').value })
    : await tbBusy($('#tbSnmpGo'), () => api('/api/tool/snmp', { host: $('#tbSnmpHost').value, community: $('#tbSnmpComm').value }));
  if (r.error) { tbError('#tbSnmpError', r.error); $('#tbSnmpAuto').checked = false; snmpAuto(); return; }
  SN.data = r; snmpRender();
}
function snmpAuto() {
  if (SN.timer) { clearInterval(SN.timer); SN.timer = null; }
  if ($('#tbSnmpAuto').checked) SN.timer = setInterval(() => { if (T.tab === 'toolbox' && !document.hidden) tbSnmp(true); }, 5000);
}

/* ------------------------------------------------------------------------ */
/* Toolbox: switch port finder, traffic by program                          */
/* ------------------------------------------------------------------------ */
const SW = { timer: null, loaded: false };

function swNeighbor(n) {
  const rows = [['Switch', n.systemName || n.chassisId], ['Port', n.portDescription && n.portId && !n.portDescription.includes(n.portId) ? `${n.portId} (${n.portDescription})` : (n.portDescription || n.portId)],
    ['VLAN', n.vlan ? n.vlan + (n.vlanNames && n.vlanNames[n.vlan] ? ` (${n.vlanNames[n.vlan]})` : '') : null], ['Voice VLAN', n.voiceVlan],
    ['Switch address', n.managementAddress, true], ['Model / software', n.platform ? `${n.platform}${n.systemDescription ? ', ' + n.systemDescription : ''}` : n.systemDescription],
    ['It is a', (n.capabilities || []).join(', ')], ['Switch hardware address', n.chassisId && n.chassisId.includes(':') ? n.chassisId : n.sourceMac, true], ['Heard through', n.protocol]];
  return `<div class="tb-note good" style="margin-top:8px"><b>${esc(n.summary)}</b></div><div class="kv">${kvHtml(rows)}</div>`;
}

async function swPoll(first) {
  const st = await api('/api/tool/switchport' + (first ? '?ifaces=1' : ''));
  if (st.error) return;
  if (st.interfaces) {
    $('#tbSwIface').innerHTML = st.interfaces.map(i => `<option value="${esc(i.id)}"${i.primary ? ' selected' : ''}>${esc(i.label)}</option>`).join('') || '<option value="">No network connection found</option>';
  }
  const run = st.running;
  $('#tbSwGo').textContent = run ? 'Stop' : 'Listen'; $('#tbSwGo').classList.toggle('stop', run);
  $('#tbSwProgress').classList.toggle('hidden', !run);
  if (run) {
    $('#tbSwBar').style.width = Math.min(100, Math.round(100 * st.elapsed / st.listenFor)) + '%';
    $('#tbSwMsg').textContent = st.helperState === 'starting' && st.elapsed < 4 ? (st.message || 'Starting…') : `Listening on ${st.iface}… ${st.elapsed} of up to ${st.listenFor} s`;
    $('#tbSwOut').innerHTML = (st.neighbors || []).map(swNeighbor).join('');
    if (!SW.timer) SW.timer = setInterval(() => swPoll(false), 1500);
  } else {
    if (SW.timer) { clearInterval(SW.timer); SW.timer = null; }
    const r = st.result;
    if (r) {
      tbError('#tbSwError', r.error || '');
      $('#tbSwOut').innerHTML = r.neighbors.length ? r.neighbors.map(swNeighbor).join('') :
        (r.error ? '' : `<div class="tb-note warn"><b>No switch announced itself</b><span>${esc(r.text || '')}</span></div>`);
    }
  }
}

async function tbSwitch() {
  tbError('#tbSwError', '');
  const running = $('#tbSwGo').classList.contains('stop');
  const r = await api(running ? '/api/tool/switchport/stop' : '/api/tool/switchport/start', { iface: $('#tbSwIface').value });
  if (r.error) { tbError('#tbSwError', r.error); return; }
  $('#tbSwOut').innerHTML = '';
  swPoll(false);
}

const PG = { timer: null };
function progRender(d) {
  const tr = d.traffic || {}, res = tr.result, run = tr.running;
  $('#tbProgGo').textContent = run ? 'Stop' : 'Measure traffic'; $('#tbProgGo').classList.toggle('stop', !!run);
  $('#tbProgProgress').classList.toggle('hidden', !run);
  if (run) {
    $('#tbProgBar').style.width = Math.min(100, Math.round(100 * tr.elapsed / tr.seconds)) + '%';
    $('#tbProgMsg').textContent = tr.helperState === 'starting' && tr.elapsed < 4 ? (tr.message || 'Starting…') : `Measuring… ${Math.round(tr.elapsed)} of ${tr.seconds} s`;
  }
  if (!d.supported) { $('#tbProgNote').textContent = d.note || ''; $('#tbProgTable tbody').innerHTML = ''; $('#tbProgGo').disabled = true; return; }
  tbError('#tbProgError', (res && res.error) || '');
  const traffic = new Map(((res && res.programs) || []).map(p => [p.name, p]));
  const rows = d.programs.map(p => ({ ...p, t: traffic.get(p.name) }));
  for (const [name, t] of traffic) if (!d.programs.some(p => p.name === name)) rows.push({ name, pids: [], connections: 0, peers: [], listening: [], peerCount: 0, t });
  rows.sort((a, b) => ((b.t ? b.t.down + b.t.up : -1) - (a.t ? a.t.down + a.t.up : -1)) || (b.connections - a.connections));
  $('#tbProgNote').textContent = res && !res.error ? (res.text || `Measured ${res.iface ? 'on ' + res.iface + ' ' : ''}for ${res.seconds} s at ${tbWhen(res.ts)}: ${fmtBytes(res.down)} down and ${fmtBytes(res.up)} up in total. Rates are the average over that time.`) :
    'Press "Measure traffic" to see how much each program is moving. The list below shows who is connected to what right now.';
  $('#tbProgTable tbody').innerHTML = rows.map(p => {
    const peers = (p.t && p.t.peers.length ? p.t.peers.map(x => `${esc(x.ip)} <span class="soft">${fmtBytes(x.bytes)}</span>`) : p.peers.map(x => esc(x.ip) + (x.count > 1 ? ` <span class="soft">×${x.count}</span>` : '')));
    return `<tr class="${p.t || p.connections ? '' : 'dim'}"><td>${esc(p.name)}${p.pids.length ? `<span class="sub">process ${p.pids.slice(0, 4).join(', ')}${p.pids.length > 4 ? '…' : ''}</span>` : ''}</td>` +
      `<td>${p.t ? tbBps(p.t.downBps) : ''}</td><td>${p.t ? tbBps(p.t.upBps) : ''}</td><td>${p.connections || ''}${p.localOnly ? `<span class="sub">${p.localOnly} to this computer</span>` : ''}</td>` +
      `<td class="mono">${peers.join('<br>')}${p.peerCount > p.peers.length && !(p.t && p.t.peers.length) ? `<span class="sub">and ${p.peerCount - p.peers.length} more</span>` : ''}</td><td class="mono">${p.listening.map(esc).join(', ')}</td></tr>`;
  }).join('') || '<tr class="dim"><td colspan="6">No program has a network connection open.</td></tr>';
}
async function progLoad() {
  const d = await api('/api/tool/programs');
  if (d.error) { tbError('#tbProgError', d.error); return; }
  progRender(d);
  const run = d.traffic && d.traffic.running;
  if (run && !PG.timer) PG.timer = setInterval(progLoad, 1000);
  if (!run && PG.timer) { clearInterval(PG.timer); PG.timer = null; }
}
async function tbProgMeasure() {
  tbError('#tbProgError', '');
  const running = $('#tbProgGo').classList.contains('stop');
  const r = await api(running ? '/api/tool/programs/stop' : '/api/tool/programs/measure', { seconds: +$('#tbProgSecs').value });
  if (r.error) { tbError('#tbProgError', r.error); return; }
  progLoad();
}

function wireStageD() {
  $('#tbSwGo').onclick = tbSwitch;
  $('#tbProgRefresh').onclick = progLoad;
  $('#tbProgGo').onclick = tbProgMeasure;
  $('#tbQualGo').onclick = tbQual;
  $('#tbMtuGo').onclick = tbMtu;
  $('#tbSnmpGo').onclick = () => tbSnmp(false);
  $('#tbSnmpAuto').onchange = snmpAuto;
  $('#tbSnmpUpOnly').onchange = snmpRender;
  ENTER_MAP.push(['#tbQualHost', '#tbQualGo', () => !$('#tbQualGo').classList.contains('stop')], ['#tbMtuHost', '#tbMtuGo'], ['#tbSnmpHost,#tbSnmpComm', '#tbSnmpGo']);
}

TAB_HOOKS.internet = () => { inetPoll(); connLoad(false); };
TAB_HOOKS.scan = scanChangesLoad;
TAB_HOOKS.toolbox = async () => {
  qualPoll(); progLoad(); swPoll(!SW.loaded); SW.loaded = true;
  if (TB.wolLoaded) return;
  TB.wolLoaded = true;
  const s = (await api('/api/settings')).settings || {};
  tbWakeSaved(s.wolSaved || []);
  if (['tcp', 'udp', 'both'].includes(s.portCheckProto)) { TB.proto = s.portCheckProto; $$('#tbPortProto button').forEach(x => x.classList.toggle('on', x.dataset.v === TB.proto)); }
  if (s.snmpViewer && !$('#tbSnmpHost').value) { $('#tbSnmpHost').value = s.snmpViewer.host || ''; $('#tbSnmpComm').value = s.snmpViewer.community || ''; }
};
wireStageC();
wireStageD();
wireInternet();
wireToolbox();
