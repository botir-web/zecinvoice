// Zcash transaction / block parser (v4 Sapling and v5 NU5 formats, ZIP 225).
// Extracts what we need for payment verification: transparent outputs,
// Sapling outputs and Orchard actions. Also computes the txid.
import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { Reader, bytesToHex, concat, bigIntToLe, utf8 } from './bytes.js';

const dsha = (b) => sha256(sha256(b));

function readTransparent(r) {
  const vin = [];
  const nIn = r.compactSize();
  for (let i = 0; i < nIn; i++) {
    const prevHash = r.bytes(32), prevIndex = r.u32();
    const script = r.bytes(r.compactSize());
    const sequence = r.u32();
    vin.push({ prevHash, prevIndex, script, sequence });
  }
  const vout = [];
  const nOut = r.compactSize();
  for (let i = 0; i < nOut; i++) {
    const value = r.u64();
    const script = r.bytes(r.compactSize());
    vout.push({ value, script });
  }
  return { vin, vout };
}

function readAction(r) {
  const cv = r.bytes(32), nf = r.bytes(32), rk = r.bytes(32), cmx = r.bytes(32), epk = r.bytes(32);
  const encCiphertext = r.bytes(580), outCiphertext = r.bytes(80);
  return { cv, nf, rk, cmx, epk, encCiphertext, outCiphertext };
}

// ZIP 248 v7: common fields, value-pool-delta map, then length-prefixed bundles.
function readV7(r, tx) {
  tx.consensusBranchId = r.u32();
  tx.expiryHeight = r.u32();
  const nDeltas = r.compactSize();
  for (let i = 0; i < nDeltas; i++) { r.compactSize(); r.compactSize(); r.skip(8); }
  const nEffect = r.compactSize();
  for (let i = 0; i < nEffect; i++) {
    const type = r.compactSize(); const variant = r.compactSize();
    const data = r.bytes(r.compactSize());
    if (variant !== 0) continue;
    const b = new Reader(data);
    if (type === 0) { // transparent
      const nIn = b.compactSize(); b.skip(40 * nIn);
      const nOut = b.compactSize();
      for (let j = 0; j < nOut; j++) { const value = b.u64(); const script = b.bytes(b.compactSize()); tx.vout.push({ value, script }); }
    } else if (type === 2) { // Sapling
      const nS = b.compactSize(); b.skip(96 * nS);
      const nO = b.compactSize();
      for (let j = 0; j < nO; j++) {
        const cv = b.bytes(32), cmu = b.bytes(32), epk = b.bytes(32);
        tx.saplingOutputs.push({ cv, cmu, epk, encCiphertext: b.bytes(580), outCiphertext: b.bytes(80) });
      }
    } else if (type === 3 || type === 4) { // Orchard / Ironwood
      const nA = b.compactSize();
      const list = type === 3 ? tx.orchardActions : tx.ironwoodActions;
      for (let j = 0; j < nA; j++) list.push(readAction(b));
    }
  }
  const nAuth = r.compactSize();
  for (let i = 0; i < nAuth; i++) { r.compactSize(); r.compactSize(); r.skip(r.compactSize()); }
}

/** Parse one transaction starting at reader position. Returns tx object. */
export function readTransaction(r) {
  const start = r.pos;
  const header = r.u32();
  const overwintered = header >>> 31;
  const version = header & 0x7fffffff;
  const tx = { version, vin: [], vout: [], saplingOutputs: [], orchardActions: [], ironwoodActions: [] };
  if (!overwintered || version < 4) {
    throw new Error(`unsupported transaction version ${version}`);
  }
  tx.versionGroupId = r.u32();
  if (version === 4) {
    Object.assign(tx, readTransparent(r));
    tx.lockTime = r.u32();
    tx.expiryHeight = r.u32();
    tx.valueBalanceSapling = r.i64();
    const nSpends = r.compactSize();
    r.skip(384 * nSpends);
    const nOutputs = r.compactSize();
    for (let i = 0; i < nOutputs; i++) {
      const cv = r.bytes(32), cmu = r.bytes(32), epk = r.bytes(32);
      const encCiphertext = r.bytes(580), outCiphertext = r.bytes(80);
      r.skip(192);
      tx.saplingOutputs.push({ cv, cmu, epk, encCiphertext, outCiphertext });
    }
    const nJs = r.compactSize();
    if (nJs > 0) { r.skip(1698 * nJs); r.skip(32 + 64); }
    if (nSpends + nOutputs > 0) r.skip(64);
  } else if (version === 7) {
    readV7(r, tx);
  } else if (version === 5 || version === 6) {
    tx.consensusBranchId = r.u32();
    tx.lockTime = r.u32();
    tx.expiryHeight = r.u32();
    Object.assign(tx, readTransparent(r));
    const nSpends = r.compactSize();
    r.skip(96 * nSpends);
    const nOutputs = r.compactSize();
    for (let i = 0; i < nOutputs; i++) {
      const cv = r.bytes(32), cmu = r.bytes(32), epk = r.bytes(32);
      const encCiphertext = r.bytes(580), outCiphertext = r.bytes(80);
      tx.saplingOutputs.push({ cv, cmu, epk, encCiphertext, outCiphertext });
    }
    if (nSpends + nOutputs > 0) tx.valueBalanceSapling = r.i64();
    if (nSpends > 0) r.skip(32);
    r.skip(192 * nSpends + 64 * nSpends + 192 * nOutputs);
    if (nSpends + nOutputs > 0) r.skip(64);
    const nActions = r.compactSize();
    for (let i = 0; i < nActions; i++) tx.orchardActions.push(readAction(r));
    if (nActions > 0) {
      tx.flagsOrchard = r.u8();
      tx.valueBalanceOrchard = r.i64();
      r.skip(32);
      r.skip(r.compactSize());
      r.skip(64 * nActions + 64);
    }
    if (version === 6) { // ZIP 229: Ironwood bundle, same action encoding as Orchard
      const nIw = r.compactSize();
      for (let i = 0; i < nIw; i++) tx.ironwoodActions.push(readAction(r));
      if (nIw > 0) { r.skip(1 + 8 + 32); r.skip(r.compactSize()); r.skip(64 * nIw + 64); }
    }
  } else {
    throw new Error(`unsupported transaction version ${version}`);
  }
  tx.raw = r.b.subarray(start, r.pos);
  // v6/v7 txids (ZIP 229/248 digests) are not computed locally; callers use the
  // explorer-provided txid for those.
  tx.txid = version === 5 ? txidV5(tx) : version === 4 ? bytesToHex(dsha(tx.raw).reverse()) : null;
  return tx;
}

export function parseTransaction(bytes) {
  const r = new Reader(bytes);
  const tx = readTransaction(r);
  if (!r.done) throw new Error('trailing bytes after transaction');
  return tx;
}

/** Parse a full serialized block; returns { height?, time, txs } */
export function parseBlock(bytes) {
  const r = new Reader(bytes);
  r.skip(4 + 32 + 32 + 32);
  const time = r.u32();
  r.skip(4 + 32);
  r.skip(r.compactSize()); // Equihash solution
  const n = r.compactSize();
  const txs = [];
  for (let i = 0; i < n; i++) txs.push(readTransaction(r));
  return { time, txs };
}

// ---- ZIP 244 txid for v5 transactions ---------------------------------------
const h = (pers, data) => blake2b(data, { dkLen: 32, personalization: utf8(pers) });
const u32le = (n) => bigIntToLe(BigInt(n), 4);
const i64le = (n) => bigIntToLe(BigInt.asUintN(64, BigInt(n)), 8);

function txidV5(tx) {
  // Reparse the raw tx to collect the exact byte fields ZIP 244 needs.
  const r = new Reader(tx.raw);
  r.skip(4 * 5);
  const nIn = r.compactSize();
  const prevouts = [], sequences = [];
  for (let i = 0; i < nIn; i++) {
    prevouts.push(r.bytes(36));
    r.skip(r.compactSize());
    sequences.push(r.bytes(4));
  }
  const nOut = r.compactSize();
  const outs = [];
  for (let i = 0; i < nOut; i++) {
    const s = r.pos;
    r.skip(8); r.skip(r.compactSize());
    outs.push(tx.raw.subarray(s, r.pos));
  }
  const header = h('ZTxIdHeadersHash', concat(tx.raw.subarray(0, 20)));
  let transparent;
  if (nIn + nOut === 0) transparent = h('ZTxIdTranspaHash', new Uint8Array());
  else transparent = h('ZTxIdTranspaHash', concat(
    h('ZTxIdPrevoutHash', concat(...prevouts)),
    h('ZTxIdSequencHash', concat(...sequences)),
    h('ZTxIdOutputsHash', concat(...outs)),
  ));

  // Sapling
  const nSpends = r.compactSize();
  const spends = [];
  for (let i = 0; i < nSpends; i++) spends.push({ cv: r.bytes(32), nf: r.bytes(32), rk: r.bytes(32) });
  const nOutputs = r.compactSize();
  r.skip(756 * nOutputs);
  let vbs = 0n, anchor = new Uint8Array(32);
  if (nSpends + nOutputs > 0) vbs = r.i64();
  if (nSpends > 0) anchor = r.bytes(32);
  let sapling;
  if (nSpends + nOutputs === 0) sapling = h('ZTxIdSaplingHash', new Uint8Array());
  else {
    const spendsCompact = h('ZTxIdSSpendCHash', concat(...spends.map((s) => s.nf)));
    const spendsNon = h('ZTxIdSSpendNHash', concat(...spends.map((s) => concat(s.cv, anchor, s.rk))));
    const spendsDigest = nSpends ? h('ZTxIdSSpendsHash', concat(spendsCompact, spendsNon)) : h('ZTxIdSSpendsHash', new Uint8Array());
    const o = tx.saplingOutputs;
    const outC = h('ZTxIdSOutC__Hash', concat(...o.map((x) => concat(x.cmu, x.epk, x.encCiphertext.subarray(0, 52)))));
    const outM = h('ZTxIdSOutM__Hash', concat(...o.map((x) => x.encCiphertext.subarray(52, 564))));
    const outN = h('ZTxIdSOutN__Hash', concat(...o.map((x) => concat(x.cv, x.encCiphertext.subarray(564), x.outCiphertext))));
    const outputsDigest = nOutputs ? h('ZTxIdSOutputHash', concat(outC, outM, outN)) : h('ZTxIdSOutputHash', new Uint8Array());
    sapling = h('ZTxIdSaplingHash', concat(spendsDigest, outputsDigest, i64le(vbs)));
  }

  // Orchard
  let orchard;
  const a = tx.orchardActions;
  if (!a.length) orchard = h('ZTxIdOrchardHash', new Uint8Array());
  else {
    // Skip the rest of the Sapling bundle, then read Orchard bundle metadata.
    r.skip(192 * nSpends + 64 * nSpends + 192 * nOutputs);
    if (nSpends + nOutputs > 0) r.skip(64);
    r.compactSize();
    r.skip(820 * a.length);
    const flags = r.u8(); const vbo = r.i64(); const anchorO = r.bytes(32);
    const c = h('ZTxIdOrcActCHash', concat(...a.map((x) => concat(x.nf, x.cmx, x.epk, x.encCiphertext.subarray(0, 52)))));
    const m = h('ZTxIdOrcActMHash', concat(...a.map((x) => x.encCiphertext.subarray(52, 564))));
    const n = h('ZTxIdOrcActNHash', concat(...a.map((x) => concat(x.cv, x.rk, x.encCiphertext.subarray(564), x.outCiphertext))));
    orchard = h('ZTxIdOrchardHash', concat(c, m, n, Uint8Array.of(flags), i64le(vbo), anchorO));
  }
  const pers = new Uint8Array(16);
  pers.set(utf8('ZcashTxHash_'));
  pers.set(u32le(tx.consensusBranchId), 12);
  const id = blake2b(concat(header, transparent, sapling, orchard), { dkLen: 32, personalization: pers });
  return bytesToHex(id.reverse());
}
