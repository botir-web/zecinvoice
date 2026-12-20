// Public block-explorer access (read-only). Only public chain data is fetched:
// raw transactions/blocks are downloaded and decrypted locally, so the
// viewing key never leaves the browser.
import { hexToBytes } from './zcash/bytes.js';

const BC = 'https://api.blockchair.com/zcash';

async function getJson(url) {
  const res = await fetch(url, { headers: { Accept: 'application/json' } });
  if (res.status === 402 || res.status === 429 || res.status === 430) throw new Error('Explorer rate limit reached — wait a minute and try again, or paste the raw transaction hex.');
  if (!res.ok) throw new Error(`Explorer error HTTP ${res.status}`);
  return res.json();
}

export async function getTipHeight() {
  const j = await getJson(`${BC}/stats`);
  const h = j?.data?.best_block_height ?? j?.data?.blocks - 1;
  if (!Number.isFinite(h)) throw new Error('Could not read chain tip');
  return h;
}

/** Returns { bytes, height|null } for a mainnet txid. */
export async function getRawTx(txid) {
  txid = txid.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error('A transaction id is 64 hex characters');
  const j = await getJson(`${BC}/raw/transaction/${txid}`);
  const d = j?.data?.[txid];
  if (!d || !d.raw_transaction) throw new Error('Transaction not found on the explorer (it may still be in the mempool — try again shortly)');
  let height = null;
  try {
    const m = await getJson(`${BC}/dashboards/transaction/${txid}`);
    const b = m?.data?.[txid]?.transaction?.block_id;
    if (Number.isFinite(b) && b > 0) height = b;
  } catch { /* height is optional */ }
  return { bytes: hexToBytes(d.raw_transaction), height, tip: j?.context?.state ?? null };
}

export async function getRawBlock(height) {
  const j = await getJson(`${BC}/raw/block/${height}`);
  const d = j?.data?.[height] ?? j?.data?.[String(height)];
  if (!d || !d.raw_block) throw new Error(`Block ${height} not available`);
  return { bytes: hexToBytes(d.raw_block), txids: d.decoded_raw_block?.tx || [] };
}

/** Transparent address history: [{ txid, height, time, deltaZat }] */
export async function getAddressTxs(address) {
  const j = await getJson(`${BC}/dashboards/address/${address}?transaction_details=true&limit=50`);
  const d = j?.data?.[address];
  if (!d) return { txs: [], tip: j?.context?.state ?? null };
  const txs = (d.transactions || []).map((t) => ({
    txid: t.hash, height: t.block_id > 0 ? t.block_id : null, time: Date.parse(t.time + 'Z') || null,
    deltaZat: BigInt(Math.round(Number(t.balance_change))),
  }));
  return { txs, tip: j?.context?.state ?? null };
}

/** Live ZEC price for fiat conversion. */
export async function getZecPrice() {
  const j = await getJson('https://api.coingecko.com/api/v3/simple/price?ids=zcash&vs_currencies=usd,kzt,uzs,rub,eur');
  return j?.zcash || {};
}
