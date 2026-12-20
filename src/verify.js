// Payment verification: match decrypted notes / transparent outputs to invoices.
import { parseTransaction, parseBlock } from './zcash/tx.js';
import { decryptTransaction } from './zcash/notes.js';
import { formatZec } from './zip321.js';

/** Extract invoice id (INV-XXXXXX) from a memo. */
export const invoiceIdFromMemo = (text) => (text || '').toUpperCase().match(/INV-[0-9A-Z]{6}/)?.[0] || null;

/**
 * Decrypt a transaction and return what this wallet received.
 * keys: parsed viewing key ({sapling?, orchard?})
 */
export function inspectTx(bytes, keys, knownTxid) {
  const tx = parseTransaction(bytes);
  if (!tx.txid && knownTxid) tx.txid = knownTxid;
  const notes = keys ? decryptTransaction(tx, keys) : [];
  return { tx, notes };
}

/**
 * Decide the status of an invoice given decrypted notes for one tx.
 * Returns { status: 'paid'|'underpaid'|'nomatch', receivedZat, matchedBy }
 */
export function matchNotes(invoice, notes) {
  notes = notes.filter((n) => n.commitmentValid !== false); // drop forged ciphertexts
  const want = BigInt(invoice.amountZat);
  const byMemo = notes.filter((n) => invoiceIdFromMemo(n.memo.text) === invoice.id);
  let pool = byMemo, matchedBy = 'memo';
  if (!pool.length) {
    // Fall back to exact amount match (some wallets drop memos)
    pool = notes.filter((n) => n.value === want);
    matchedBy = 'amount';
  }
  if (!pool.length) return { status: 'nomatch', receivedZat: 0n, matchedBy: null };
  const received = pool.reduce((s, n) => s + n.value, 0n);
  return { status: received >= want ? 'paid' : 'underpaid', receivedZat: received, matchedBy };
}

/** Scan a raw block; returns [{txid, notes}] for txs that pay us. Yields to UI between txs. */
export async function scanBlock(bytes, keys, txids = []) {
  const { txs } = parseBlock(bytes);
  txs.forEach((t, i) => { if (!t.txid && txids[i]) t.txid = txids[i]; });
  const hits = [];
  let shielded = 0;
  for (let i = 0; i < txs.length; i++) {
    shielded += txs[i].orchardActions.length + txs[i].ironwoodActions.length + txs[i].saplingOutputs.length;
    const notes = decryptTransaction(txs[i], keys);
    if (notes.length) hits.push({ txid: txs[i].txid, notes });
    if (i % 8 === 7) await new Promise((r) => setTimeout(r));
  }
  return { hits, txCount: txs.length, shielded };
}

export const describeNotes = (notes) =>
  notes.map((n) => `${formatZec(n.value)} ZEC (${n.pool}${n.commitmentValid === true ? ', commitment ✓' : n.commitmentValid === false ? ', ✖ FORGED: commitment mismatch' : ''})${n.memo.text ? ` memo: “${n.memo.text}”` : ''}`).join('; ');
