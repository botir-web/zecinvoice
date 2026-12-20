import QRCode from 'qrcode';
import { base64urlnopad } from '@scure/base';
import { classifyAddress, parseViewingKey } from './zcash/unified.js';
import { hexToBytes, utf8 } from './zcash/bytes.js';
import { buildPaymentUri, parseZec, formatZec } from './zip321.js';
import * as explorer from './explorer.js';
import { inspectTx, matchNotes, scanBlock, describeNotes, invoiceIdFromMemo } from './verify.js';

// ---------------------------------------------------------------- storage --
const KEY = 'zecinvoice:v1';
const load = () => { try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch { return {}; } };
let db = Object.assign({ settings: {}, invoices: [] }, load());
const save = () => { try { localStorage.setItem(KEY, JSON.stringify(db)); } catch { /* private mode */ } };
const findInvoice = (id) => db.invoices.find((i) => i.id === id);

// ---------------------------------------------------------------- helpers --
const $ = (s, el = document) => el.querySelector(s);
const app = $('#app');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (s, n = 10) => (s && s.length > 2 * n + 3 ? `${s.slice(0, n)}…${s.slice(-n)}` : s);
const fmtDate = (t) => (t ? new Date(t).toLocaleString() : '—');
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2200);
}
async function copy(text, what = 'Copied') {
  try { await navigator.clipboard.writeText(text); } catch {
    const ta = document.createElement('textarea'); ta.value = text; document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove();
  }
  toast(`${what} ✓`);
}
document.addEventListener('click', (e) => {
  const c = e.target.closest('[data-copy]');
  if (c) { e.preventDefault(); copy(c.dataset.copy, c.dataset.what || 'Copied'); }
});
function randomId() {
  const A = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ', b = crypto.getRandomValues(new Uint8Array(6));
  return 'INV-' + Array.from(b, (x) => A[x % A.length]).join('');
}
const encodePayload = (o) => base64urlnopad.encode(utf8(JSON.stringify(o)));
const decodePayload = (s) => JSON.parse(new TextDecoder().decode(base64urlnopad.decode(s)));
const baseUrl = () => location.href.split('#')[0];

function statusOf(inv) {
  if (inv.status === 'paid' || inv.status === 'cancelled' || inv.status === 'underpaid') return inv.status;
  if (inv.expiresAt && Date.now() > inv.expiresAt) return 'expired';
  return 'pending';
}
const pill = (s) => `<span class="pill ${s}">${s}</span>`;

function invoiceUri(inv) {
  return buildPaymentUri({
    address: inv.address, amountZat: BigInt(inv.amountZat), shielded: inv.shielded,
    memo: inv.memo, label: inv.merchant || undefined,
  });
}
function payPayload(inv) {
  return encodePayload({ v: 1, id: inv.id, a: inv.address, z: inv.amountZat, m: inv.memo, n: inv.merchant, d: inv.description, c: inv.client, x: inv.expiresAt, f: inv.fiat });
}
const payLink = (inv) => `${baseUrl()}#/pay/${payPayload(inv)}`;

function keysOrNull() {
  if (!db.settings.viewingKey) return null;
  try { return parseViewingKey(db.settings.viewingKey); } catch { return null; }
}

// ----------------------------------------------------------------- router --
const routes = [
  [/^#\/?$/, viewDashboard],
  [/^#\/new$/, viewNew],
  [/^#\/settings$/, viewSettings],
  [/^#\/invoice\/(INV-[0-9A-Z]{6})$/, viewInvoice],
  [/^#\/pay\/([A-Za-z0-9_-]+)$/, viewPay],
  [/^#\/receipt\/([A-Za-z0-9_-]+)\/([0-9a-fA-F]{64})$/, viewReceipt],
];
function route() {
  const h = location.hash || '#/';
  document.querySelectorAll('#nav a').forEach((a) => a.classList.toggle('active', a.getAttribute('href') === h));
  for (const [re, fn] of routes) { const m = h.match(re); if (m) { window.scrollTo(0, 0); return fn(...m.slice(1)); } }
  app.innerHTML = `<div class="card empty">Page not found. <a href="#/">Go home</a></div>`;
}
window.addEventListener('hashchange', route);

// -------------------------------------------------------------- dashboard --
function viewDashboard() {
  const s = db.settings;
  if (!s.address) {
    app.innerHTML = `
      <section class="hero">
        <div>
          <h1>Get paid in ZEC — privately.</h1>
          <p>ZecInvoice lets freelancers and small businesses send Zcash payment requests and confirm shielded payments without exposing their balance, their customers, or their keys to any server.</p>
          <a class="btn primary" href="#/settings">Set up in 30 seconds →</a>
        </div>
        <ol>
          <li>Paste your Zcash receiving address</li>
          <li>Create a request → share link or QR</li>
          <li>Customer pays from any ZIP-321 wallet</li>
          <li>Verify the shielded payment locally with your viewing key</li>
        </ol>
      </section>`;
    return;
  }
  const inv = [...db.invoices].sort((a, b) => b.createdAt - a.createdAt);
  const sum = (f) => formatZec(inv.filter(f).reduce((t, i) => t + BigInt(i.amountZat), 0n));
  app.innerHTML = `
    <div class="row" style="justify-content:space-between;margin-bottom:16px">
      <div><h1>${esc(s.name || 'My business')}</h1><p class="lead mono">${esc(short(s.address, 14))}</p></div>
      <div class="row">
        <button class="btn" id="scan" ${keysOrNull() ? '' : 'disabled title="Add a viewing key in Settings"'}>🔍 Scan chain for payments</button>
        <a class="btn primary" href="#/new">+ New request</a>
      </div>
    </div>
    <div class="grid3" style="margin-bottom:18px">
      <div class="stat"><span>Paid</span><b>${sum((i) => statusOf(i) === 'paid')} ZEC</b></div>
      <div class="stat"><span>Awaiting payment</span><b>${sum((i) => statusOf(i) === 'pending')} ZEC</b></div>
      <div class="stat"><span>Requests</span><b>${inv.length}</b></div>
    </div>
    <div id="scanlog" class="log"></div>
    <div class="card" style="margin-top:18px">
      <h2>Payment requests</h2>
      ${inv.length ? `<table><thead><tr><th>ID</th><th>Client / description</th><th>Amount</th><th>Created</th><th>Status</th></tr></thead><tbody>
        ${inv.map((i) => `<tr class="click" data-id="${i.id}"><td class="mono">${i.id}</td><td>${esc(i.client || '—')}<div class="hint">${esc(i.description || '')}</div></td>
        <td><b>${formatZec(i.amountZat)}</b> ZEC${i.fiat ? `<div class="hint">${esc(i.fiat)}</div>` : ''}</td><td class="hint">${fmtDate(i.createdAt)}</td><td>${pill(statusOf(i))}</td></tr>`).join('')}
      </tbody></table>` : `<div class="empty">No requests yet. <a href="#/new">Create your first payment request →</a></div>`}
    </div>`;
  app.querySelectorAll('tr[data-id]').forEach((tr) => tr.addEventListener('click', () => { location.hash = `#/invoice/${tr.dataset.id}`; }));
  $('#scan')?.addEventListener('click', (e) => scanChain(e.target, $('#scanlog')));
}

// ----------------------------------------------------------- new request --
let priceCache = null;
async function zecPrice() {
  if (priceCache && Date.now() - priceCache.t < 120000) return priceCache.p;
  const p = await explorer.getZecPrice(); priceCache = { p, t: Date.now() }; return p;
}

function viewNew() {
  if (!db.settings.address) { location.hash = '#/settings'; return; }
  app.innerHTML = `
    <h1>New payment request</h1>
    <p class="lead">Your customer gets a link and a QR code that opens in any Zcash wallet (ZIP-321).</p>
    <form class="card" id="f">
      <div class="grid2">
        <div><label>Client <span class="hint">(optional, stays on your device)</span></label><input name="client" placeholder="e.g. Aruzhan — logo design" maxlength="80"></div>
        <div><label>Expires in</label><select name="exp"><option value="1">1 day</option><option value="3">3 days</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="0">Never</option></select></div>
      </div>
      <label>What is it for? <span class="hint">(shown to the payer)</span></label>
      <input name="description" placeholder="Website landing page — 50% prepayment" maxlength="140">
      <div class="grid2">
        <div><label>Amount</label><input name="amount" inputmode="decimal" placeholder="0.25" required></div>
        <div><label>Currency</label><select name="cur"><option>ZEC</option><option>USD</option><option>KZT</option><option>UZS</option><option>RUB</option><option>EUR</option></select></div>
      </div>
      <div id="conv" class="hint" style="margin-top:8px"></div>
      <div class="note info">🔒 The invoice id is put in the encrypted memo, so only you (with your viewing key) can link the payment to this request. Nothing is sent to any server.</div>
      <button class="btn primary" type="submit">Create request</button>
    </form>`;
  const f = $('#f');
  const conv = async () => {
    const cur = f.cur.value, amt = parseFloat(f.amount.value);
    if (cur === 'ZEC' || !(amt > 0)) { $('#conv').textContent = ''; return; }
    try {
      const p = await zecPrice(); const rate = p[cur.toLowerCase()];
      $('#conv').textContent = rate ? `≈ ${(amt / rate).toFixed(8).replace(/0+$/, '')} ZEC at 1 ZEC = ${rate.toLocaleString()} ${cur} (CoinGecko)` : 'No rate available';
    } catch { $('#conv').textContent = 'Could not load exchange rate — enter the amount in ZEC'; }
  };
  f.amount.addEventListener('input', conv); f.cur.addEventListener('change', conv);
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = f.querySelector('button[type=submit]'); btn.disabled = true;
    try {
      let amountZat, fiat = null;
      if (f.cur.value === 'ZEC') amountZat = parseZec(f.amount.value);
      else {
        const p = await zecPrice(); const rate = p[f.cur.value.toLowerCase()];
        const amt = parseFloat(f.amount.value);
        if (!rate || !(amt > 0)) throw new Error('Exchange rate unavailable — please enter the amount in ZEC');
        amountZat = parseZec((amt / rate).toFixed(8));
        fiat = `${amt.toLocaleString()} ${f.cur.value} @ ${rate.toLocaleString()}`;
      }
      if (amountZat <= 0n) throw new Error('Amount must be greater than zero');
      const s = db.settings, info = classifyAddress(s.address);
      const id = randomId();
      const desc = f.description.value.trim();
      const memo = `${id} · ${s.name || 'ZecInvoice'}${desc ? ' · ' + desc : ''}`.slice(0, 200);
      const days = Number(f.exp.value);
      const inv = {
        id, createdAt: Date.now(), expiresAt: days ? Date.now() + days * 864e5 : null,
        address: s.address, shielded: info.shielded, network: info.network, merchant: s.name || '',
        client: f.client.value.trim(), description: desc, amountZat: amountZat.toString(), fiat, memo,
        status: 'pending', createdHeight: null, payments: [],
      };
      db.invoices.push(inv); save();
      explorer.getTipHeight().then((h) => { inv.createdHeight = h; save(); }).catch(() => {});
      location.hash = `#/invoice/${id}`;
    } catch (err) { toast(err.message); btn.disabled = false; }
  });
}

// ---------------------------------------------------------------- invoice --
async function viewInvoice(id) {
  const inv = findInvoice(id);
  if (!inv) { app.innerHTML = `<div class="card empty">Request ${esc(id)} is not stored in this browser.</div>`; return; }
  const uri = invoiceUri(inv), link = payLink(inv), st = statusOf(inv);
  const keys = keysOrNull();
  app.innerHTML = `
    <div class="row" style="justify-content:space-between"><div><a href="#/" class="hint">← Dashboard</a><h1>${inv.id} ${pill(st)}</h1>
      <p class="lead">${esc(inv.client || '')}${inv.client && inv.description ? ' — ' : ''}${esc(inv.description || '')}</p></div></div>
    <div class="grid2">
      <div class="card">
        <div class="amount">${formatZec(inv.amountZat)} <small>ZEC</small></div>
        ${inv.fiat ? `<div class="hint">${esc(inv.fiat)}</div>` : ''}
        <canvas id="qr" class="qr" style="margin-top:14px"></canvas>
        <div class="row" style="justify-content:center;margin-top:14px">
          <button class="btn primary" data-copy="${esc(link)}" data-what="Payment link copied">🔗 Copy payment link</button>
          <a class="btn" target="_blank" rel="noopener" href="https://t.me/share/url?url=${encodeURIComponent(link)}&text=${encodeURIComponent(`Payment request ${inv.id}: ${formatZec(inv.amountZat)} ZEC`)}">Telegram</a>
          <a class="btn" href="${esc(link)}" target="_blank" rel="noopener">Preview</a>
        </div>
      </div>
      <div class="card">
        <h2>Details</h2>
        <dl class="kv">
          <dt>Address</dt><dd class="mono">${esc(short(inv.address, 12))}</dd><dd><button class="btn small" data-copy="${esc(inv.address)}">Copy</button></dd>
          <dt>Pool</dt><dd>${inv.shielded ? '🛡️ Shielded' : '⚠️ Transparent (public)'}</dd><dd></dd>
          <dt>Memo</dt><dd>${inv.shielded ? esc(inv.memo) : '<span class="hint">not supported for transparent addresses</span>'}</dd><dd></dd>
          <dt>ZIP-321</dt><dd class="mono">${esc(short(uri, 18))}</dd><dd><button class="btn small" data-copy="${esc(uri)}">Copy</button></dd>
          <dt>Created</dt><dd>${fmtDate(inv.createdAt)}${inv.createdHeight ? ` · block ${inv.createdHeight}` : ''}</dd><dd></dd>
          <dt>Expires</dt><dd>${inv.expiresAt ? fmtDate(inv.expiresAt) : 'never'}</dd><dd></dd>
        </dl>
        ${inv.payments?.length ? `<h2 style="margin-top:18px">Payments found</h2>${inv.payments.map((p) => `
          <div class="note ${p.status === 'paid' ? 'ok' : 'warn'}"><b>${formatZec(p.receivedZat)} ZEC</b> ${p.status === 'paid' ? '✔ verified' : '— underpaid'} (matched by ${p.matchedBy})<br>
          <span class="mono">tx ${esc(p.txid)}</span><br><span class="hint">${p.height ? `block ${p.height}` : 'unconfirmed'} · checked ${fmtDate(p.checkedAt)}</span></div>`).join('')}` : ''}
        <div class="row" style="margin-top:14px">
          ${st !== 'paid' ? '<button class="btn small" id="markpaid">Mark paid manually</button>' : ''}
          ${st === 'pending' ? '<button class="btn small" id="cancel">Cancel request</button>' : ''}
          <button class="btn small" id="del">Delete</button>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>Verify payment</h2>
      ${inv.shielded ? (keys
        ? `<p class="hint">Your viewing key (${keys.receivers.join(', ')}) decrypts the transaction <b>in this browser</b>. Only the public raw transaction is downloaded from a block explorer.</p>`
        : `<div class="note warn">Add a viewing key in <a href="#/settings">Settings</a> to verify shielded payments automatically.</div>`)
        : `<p class="hint">Transparent payments are public, so they are checked directly against the address history.</p>`}
      <div class="row">
        <input id="txid" class="mono" placeholder="Transaction id (64 hex chars) — from the payer or your wallet">
        <button class="btn dark" id="verify">Verify transaction</button>
        ${inv.shielded ? `<button class="btn" id="scanbtn" ${keys ? '' : 'disabled'}>Scan recent blocks</button>` : `<button class="btn" id="tcheck">Check address</button>`}
      </div>
      <details><summary>Explorer unavailable? Paste the raw transaction hex instead</summary>
        <textarea id="rawhex" class="mono" placeholder="050000800a27a726b4d0d6c2..."></textarea>
        <button class="btn small" id="verifyraw" style="margin-top:8px">Verify raw transaction</button>
      </details>
      <div id="vlog" class="log"></div>
    </div>`;
  QRCode.toCanvas($('#qr'), uri, { errorCorrectionLevel: 'M', margin: 1, width: 560 }).catch(() => {});
  const vlog = $('#vlog');
  const log = (m) => { vlog.textContent += m + '\n'; vlog.scrollTop = vlog.scrollHeight; };
  $('#markpaid')?.addEventListener('click', () => { if (confirm('Mark as paid without on-chain verification?')) { inv.status = 'paid'; inv.payments.push({ txid: 'manual', receivedZat: inv.amountZat, status: 'paid', matchedBy: 'manual', checkedAt: Date.now() }); save(); route(); } });
  $('#cancel')?.addEventListener('click', () => { inv.status = 'cancelled'; save(); route(); });
  $('#del').addEventListener('click', () => { if (confirm(`Delete ${inv.id} from this browser?`)) { db.invoices = db.invoices.filter((i) => i !== inv); save(); location.hash = '#/'; } });
  const run = async (btn, fn) => { btn.disabled = true; vlog.textContent = ''; try { await fn(); } catch (e) { log('✖ ' + e.message); } finally { btn.disabled = false; } };
  $('#verify').addEventListener('click', (e) => run(e.target, () => verifyTxid(inv, $('#txid').value, log)));
  $('#verifyraw').addEventListener('click', (e) => run(e.target, () => verifyBytes(inv, hexToBytes($('#rawhex').value), null, log)));
  $('#scanbtn')?.addEventListener('click', (e) => run(e.target, () => scanChain(e.target, vlog, inv)));
  $('#tcheck')?.addEventListener('click', (e) => run(e.target, () => checkTransparent(inv, log)));
  if (pendingAutoVerify && pendingAutoVerify.id === inv.id) {
    const tx = pendingAutoVerify.txid; pendingAutoVerify = null;
    $('#txid').value = tx; $('#verify').click();
  }
}

function recordPayment(inv, p) {
  inv.payments = (inv.payments || []).filter((x) => x.txid !== p.txid);
  inv.payments.push(p);
  const total = inv.payments.filter((x) => x.matchedBy !== 'manual').reduce((s, x) => s + BigInt(x.receivedZat), 0n);
  inv.status = total >= BigInt(inv.amountZat) ? 'paid' : 'underpaid';
  save();
}

async function verifyTxid(inv, txid, log) {
  if (!inv.shielded) return checkTransparent(inv, log, txid.trim().toLowerCase());
  log(`→ Downloading public raw transaction ${short(txid.trim(), 8)} from explorer…`);
  const { bytes, height, tip } = await explorer.getRawTx(txid);
  log(`  ${bytes.length} bytes${height ? `, mined in block ${height}${tip ? ` (${tip - height + 1} confirmations)` : ''}` : ', not yet mined'}`);
  await verifyBytes(inv, bytes, height, log, txid.trim().toLowerCase());
}

async function verifyBytes(inv, bytes, height, log, knownTxid) {
  const keys = keysOrNull();
  if (!keys) throw new Error('No viewing key configured (Settings)');
  log('→ Parsing transaction and trial-decrypting outputs locally with your viewing key…');
  const t0 = performance.now();
  const { tx, notes } = inspectTx(bytes, keys, knownTxid);
  if (!tx.txid) tx.txid = 'unknown (v' + tx.version + ')';
  log(`  v${tx.version} tx ${short(tx.txid, 8)}: ${tx.orchardActions.length} Orchard actions, ${tx.ironwoodActions.length} Ironwood actions, ${tx.saplingOutputs.length} Sapling outputs, ${tx.vout.length} transparent outputs (${Math.round(performance.now() - t0)} ms)`);
  if (!notes.length) { log('✖ No output in this transaction is addressed to your viewing key.'); return; }
  log(`✔ Decrypted ${notes.length} note(s) for you: ${describeNotes(notes)}`);
  const m = matchNotes(inv, notes);
  if (m.status === 'nomatch') { log(`✖ None of them matches ${inv.id} (memo or exact amount).`); return; }
  recordPayment(inv, { txid: tx.txid, height, receivedZat: m.receivedZat.toString(), status: m.status, matchedBy: m.matchedBy, checkedAt: Date.now() });
  log(m.status === 'paid' ? `✔ ${inv.id} is PAID — ${formatZec(m.receivedZat)} ZEC (matched by ${m.matchedBy}).` : `⚠ ${inv.id} UNDERPAID — received ${formatZec(m.receivedZat)} of ${formatZec(inv.amountZat)} ZEC.`);
  setTimeout(route, 1400);
}

async function checkTransparent(inv, log, onlyTxid) {
  log(`→ Fetching public history of ${short(inv.address, 8)}…`);
  const { txs, tip } = await explorer.getAddressTxs(inv.address);
  const since = inv.createdAt - 10 * 60e3;
  const cand = txs.filter((t) => t.deltaZat > 0n && (!t.time || t.time >= since) && (!onlyTxid || t.txid === onlyTxid));
  if (!cand.length) { log('✖ No incoming transaction since this request was created.'); return; }
  const want = BigInt(inv.amountZat);
  const hit = cand.find((t) => t.deltaZat === want) || cand.find((t) => t.deltaZat > want) || cand[0];
  const status = hit.deltaZat >= want ? 'paid' : 'underpaid';
  recordPayment(inv, { txid: hit.txid, height: hit.height, receivedZat: hit.deltaZat.toString(), status, matchedBy: 'amount', checkedAt: Date.now() });
  log(`${status === 'paid' ? '✔' : '⚠'} Received ${formatZec(hit.deltaZat)} ZEC in ${short(hit.txid, 8)}${hit.height && tip ? ` (${tip - hit.height + 1} confirmations)` : ''}`);
  setTimeout(route, 1400);
}

// Scan blocks since the oldest pending shielded invoice and auto-match by memo.
async function scanChain(btn, logEl, only) {
  const keys = keysOrNull();
  const log = (m) => { logEl.textContent += m + '\n'; logEl.scrollTop = logEl.scrollHeight; };
  logEl.textContent = '';
  if (!keys) { log('✖ Add a viewing key in Settings first.'); return; }
  const pending = (only ? [only] : db.invoices).filter((i) => i.shielded && ['pending', 'underpaid', 'expired'].includes(statusOf(i)));
  if (!pending.length) { log('Nothing to scan — no pending shielded requests.'); return; }
  btn.disabled = true;
  try {
    const tip = await explorer.getTipHeight();
    const MAX = 40;
    let from = Math.min(...pending.map((i) => i.createdHeight || tip - 20));
    if (tip - from + 1 > MAX) { log(`(limiting scan to the last ${MAX} blocks to respect free explorer limits)`); from = tip - MAX + 1; }
    if (db.settings.scannedUpTo && db.settings.scannedUpTo >= from && !only) from = db.settings.scannedUpTo + 1;
    log(`→ Scanning blocks ${from}…${tip} — every shielded output is trial-decrypted locally.`);
    let found = 0;
    for (let h = from; h <= tip; h++) {
      const blk = await explorer.getRawBlock(h);
      const { hits, txCount, shielded } = await scanBlock(blk.bytes, keys, blk.txids);
      log(`  block ${h}: ${txCount} txs, ${shielded} shielded outputs decrypted-tested${hits.length ? ` — ${hits.length} for you!` : ''}`);
      for (const hit of hits) {
        log(`  ✔ ${short(hit.txid, 8)}: ${describeNotes(hit.notes)}`);
        for (const n of hit.notes) {
          const id = invoiceIdFromMemo(n.memo.text);
          const inv = id && findInvoice(id);
          if (inv) {
            const m = matchNotes(inv, hit.notes);
            recordPayment(inv, { txid: hit.txid, height: h, receivedZat: m.receivedZat.toString(), status: m.status, matchedBy: m.matchedBy, checkedAt: Date.now() });
            log(`    → ${inv.id} marked ${m.status.toUpperCase()}`); found++;
          }
        }
      }
      if (!only) { db.settings.scannedUpTo = h; save(); }
      await new Promise((r) => setTimeout(r, 350));
    }
    log(`Done. ${found} request(s) updated.`);
    if (found) setTimeout(route, 1500);
  } catch (e) { log('✖ ' + e.message); } finally { btn.disabled = false; }
}

// ------------------------------------------------------------------- pay --
function viewPay(payload) {
  let p;
  try { p = decodePayload(payload); } catch { app.innerHTML = `<div class="card empty">This payment link is damaged.</div>`; return; }
  let info; try { info = classifyAddress(p.a); } catch { app.innerHTML = `<div class="card empty">This payment link contains an invalid address.</div>`; return; }
  const inv = { id: p.id, address: p.a, amountZat: p.z, memo: p.m, merchant: p.n, description: p.d, shielded: info.shielded };
  const uri = invoiceUri(inv);
  const expired = p.x && Date.now() > p.x;
  app.innerHTML = `
    <div class="paybox">
      <div class="card">
        <div class="merchant"><div class="avatar">${esc((p.n || 'Z').trim()[0]?.toUpperCase() || 'Z')}</div>
          <div><b>${esc(p.n || 'Zcash payment request')}</b><div class="hint">requests a payment · ${esc(p.id)}</div></div></div>
        ${p.d ? `<p>${esc(p.d)}</p>` : ''}
        <div class="amount">${formatZec(p.z)} <small>ZEC</small></div>
        ${p.f ? `<div class="hint">${esc(p.f)}</div>` : ''}
        ${expired ? `<div class="note bad">This request expired on ${fmtDate(p.x)}. Ask the merchant for a new one.</div>` : ''}
        <canvas id="qr" class="qr" style="margin:16px auto"></canvas>
        <a class="btn primary" style="width:100%" href="${esc(uri)}">Open in Zcash wallet</a>
        <dl class="kv" style="margin-top:16px">
          <dt>Address</dt><dd class="mono">${esc(short(p.a, 10))}</dd><dd><button class="btn small" data-copy="${esc(p.a)}" data-what="Address copied">Copy</button></dd>
          <dt>Amount</dt><dd>${formatZec(p.z)} ZEC</dd><dd><button class="btn small" data-copy="${formatZec(p.z)}" data-what="Amount copied">Copy</button></dd>
          ${info.shielded ? `<dt>Memo</dt><dd class="mono">${esc(p.m)}</dd><dd><button class="btn small" data-copy="${esc(p.m)}" data-what="Memo copied">Copy</button></dd>` : ''}
        </dl>
        ${info.shielded
          ? `<div class="note ok">🛡️ Shielded payment: the amount, the memo and your identity are encrypted on-chain. Only the merchant can see them.</div>`
          : `<div class="note warn">⚠️ This is a transparent address: the payment will be publicly visible on the blockchain.</div>`}
        <p class="hint">Scan with Zashi, Zingo, Ywallet, Unstoppable or any ZIP-321 wallet. If you type it manually, include the memo so the merchant can match your payment.</p>
      </div>
      <div class="card">
        <h2>Already paid?</h2>
        <p class="hint">Paste your transaction id to get a receipt link for the merchant (optional).</p>
        <div class="row"><input id="ptx" class="mono" placeholder="transaction id"><button class="btn dark" id="rcpt">Create receipt link</button></div>
        <div id="rout"></div>
      </div>
    </div>`;
  QRCode.toCanvas($('#qr'), uri, { errorCorrectionLevel: 'M', margin: 1, width: 560 }).catch(() => {});
  $('#rcpt').addEventListener('click', () => {
    const tx = $('#ptx').value.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(tx)) { toast('A transaction id is 64 hex characters'); return; }
    const link = `${baseUrl()}#/receipt/${payload}/${tx}`;
    $('#rout').innerHTML = `<div class="note ok">Send this link to ${esc(p.n || 'the merchant')}:<br><span class="mono">${esc(short(link, 40))}</span><br>
      <button class="btn small" style="margin-top:8px" data-copy="${esc(link)}" data-what="Receipt link copied">Copy receipt link</button></div>`;
  });
}

// --------------------------------------------------------------- receipt --
let pendingAutoVerify = null;
function viewReceipt(payload, txid) {
  let p; try { p = decodePayload(payload); } catch { app.innerHTML = `<div class="card empty">Damaged receipt link.</div>`; return; }
  const inv = findInvoice(p.id);
  if (inv) { pendingAutoVerify = { id: inv.id, txid: txid.toLowerCase() }; location.hash = `#/invoice/${inv.id}`; return; }
  app.innerHTML = `<div class="paybox card"><h2>Payment receipt</h2>
    <p>The payer reports transaction <span class="mono">${esc(txid)}</span> for request <b>${esc(p.id)}</b> (${formatZec(p.z)} ZEC).</p>
    <div class="note warn">This request is not stored in this browser. Open the link on the device where you created it to verify the payment with your viewing key.</div></div>`;
}

// -------------------------------------------------------------- settings --
function viewSettings() {
  const s = db.settings;
  app.innerHTML = `
    <h1>Settings</h1>
    <p class="lead">Everything here is stored only in this browser (localStorage). No account, no server.</p>
    <form class="card" id="f">
      <label>Business / your name <span class="hint">(shown to payers)</span></label>
      <input name="name" value="${esc(s.name || '')}" placeholder="Botir Studio" maxlength="60">
      <label>Receiving address <span class="hint">— unified (u1…) recommended; Sapling (zs1…) and transparent (t1…) also work</span></label>
      <input name="address" class="mono" value="${esc(s.address || '')}" placeholder="u1…" required>
      <div id="ainfo" class="hint"></div>
      <label>Viewing key <span class="hint">— optional, enables automatic verification of shielded payments. Use a unified viewing key (uview1… or uivk1…) or a Sapling key (zxviews1…). It can only <b>see</b> incoming payments, never spend.</span></label>
      <textarea name="vk" class="mono" placeholder="uivk1… / uview1… / zxviews1…">${esc(s.viewingKey || '')}</textarea>
      <div id="kinfo" class="hint"></div>
      <div class="note info">Where to find it: <b>Zingo</b> → Wallet → Export viewing key · <b>zcash-devtool</b> / <b>zallet</b> → list-accounts (UIVK/UFVK) · <b>Ywallet</b> → Accounts → Export. Never paste a seed phrase or spending key.</div>
      <div class="row"><button class="btn primary" type="submit">Save</button>
      ${s.viewingKey ? '<button class="btn" type="button" id="forget">Forget viewing key</button>' : ''}</div>
    </form>
    <div class="card"><h2>Backup</h2><p class="hint">Invoices are only in this browser. Export them to move to another device.</p>
      <div class="row"><button class="btn small" id="exp">Export JSON</button><label class="btn small" style="margin:0">Import JSON<input type="file" id="imp" accept="application/json" hidden></label></div></div>`;
  const f = $('#f');
  const checkA = () => {
    const v = f.address.value.trim(); if (!v) { $('#ainfo').textContent = ''; return true; }
    try { const i = classifyAddress(v); $('#ainfo').innerHTML = `✔ ${i.network}net ${i.type} address · receivers: ${i.receivers.map((r) => `<span class="tag">${r}</span>`).join('')} ${i.shielded ? '🛡️' : '⚠️ transparent = public'}`; return true; }
    catch (e) { $('#ainfo').textContent = '✖ ' + e.message; return false; }
  };
  const checkK = () => {
    const v = f.vk.value.trim(); if (!v) { $('#kinfo').textContent = ''; return true; }
    try {
      const k = parseViewingKey(v);
      const usable = [k.sapling && 'Sapling', k.orchard?.ivk != null && 'Orchard + Ironwood'].filter(Boolean);
      const msg = `✔ ${k.network}net ${k.kind} · can verify: ${usable.join(' + ') || 'nothing'}`;
      $('#kinfo').textContent = msg; return true;
    } catch (e) { $('#kinfo').textContent = '✖ ' + e.message; return false; }
  };
  f.address.addEventListener('input', checkA); f.vk.addEventListener('input', checkK); checkA(); checkK();
  f.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!checkA() || !checkK()) { toast('Please fix the highlighted field'); return; }
    db.settings.name = f.name.value.trim(); db.settings.address = f.address.value.trim();
    db.settings.viewingKey = f.vk.value.trim() || null; save(); toast('Saved'); location.hash = '#/';
  });
  $('#forget')?.addEventListener('click', () => { db.settings.viewingKey = null; save(); route(); toast('Viewing key removed from this browser'); });
  $('#exp').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify({ invoices: db.invoices, settings: { name: db.settings.name, address: db.settings.address } }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'zecinvoice-backup.json'; a.click();
  });
  $('#imp').addEventListener('change', async (e) => {
    try {
      const j = JSON.parse(await e.target.files[0].text());
      const known = new Set(db.invoices.map((i) => i.id));
      (j.invoices || []).forEach((i) => { if (!known.has(i.id)) db.invoices.push(i); });
      save(); toast('Imported');
    } catch { toast('Not a ZecInvoice backup'); }
  });
}

route();
