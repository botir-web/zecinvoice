// ZIP 316 unified encodings (addresses, incoming / full viewing keys),
// plus legacy Sapling and transparent address recognition.
import { blake2b } from '@noble/hashes/blake2.js';
import { blake2s } from '@noble/hashes/blake2.js';
import { bech32, bech32m, base58check as mkB58 } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, xor, Reader, utf8, leToBigInt } from './bytes.js';
import { orchardIvkFromFvk } from './sinsemilla.js';

const base58check = mkB58(sha256);
const LH = 64;

function H(i, u, len) {
  const pers = new Uint8Array(16);
  pers.set(utf8('UA_F4Jumble_H'));
  pers[13] = i;
  return blake2b(u, { dkLen: len, personalization: pers });
}
function G(i, u, len) {
  const out = [];
  for (let j = 0; j * 64 < len; j++) {
    const pers = new Uint8Array(16);
    pers.set(utf8('UA_F4Jumble_G'));
    pers[13] = i;
    pers[14] = j & 0xff;
    pers[15] = j >> 8;
    out.push(blake2b(u, { dkLen: 64, personalization: pers }));
  }
  return concat(...out).subarray(0, len);
}

export function f4jumble(m) {
  const lL = Math.min(LH, Math.floor(m.length / 2));
  const lR = m.length - lL;
  const a = m.subarray(0, lL), b = m.subarray(lL);
  const x = xor(b, G(0, a, lR));
  const y = xor(a, H(0, x, lL));
  const d = xor(x, G(1, y, lR));
  const c = xor(y, H(1, d, lL));
  return concat(c, d);
}

export function f4jumbleInv(m) {
  const lL = Math.min(LH, Math.floor(m.length / 2));
  const lR = m.length - lL;
  const c = m.subarray(0, lL), d = m.subarray(lL);
  const y = xor(c, H(1, d, lL));
  const x = xor(d, G(1, y, lR));
  const a = xor(y, H(0, x, lL));
  const b = xor(x, G(0, a, lR));
  return concat(a, b);
}

const UNIFIED_HRPS = {
  u: { kind: 'address', network: 'main' },
  utest: { kind: 'address', network: 'test' },
  uregtest: { kind: 'address', network: 'regtest' },
  uivk: { kind: 'uivk', network: 'main' },
  uivktest: { kind: 'uivk', network: 'test' },
  uview: { kind: 'ufvk', network: 'main' },
  uviewtest: { kind: 'ufvk', network: 'test' },
};

/** Decode a unified string into { kind, network, items: [{typecode, data}] }. */
export function decodeUnified(str) {
  const { prefix, words } = bech32m.decode(str.trim().toLowerCase(), 10000);
  const meta = UNIFIED_HRPS[prefix];
  if (!meta) throw new Error(`unknown unified prefix "${prefix}"`);
  const raw = f4jumbleInv(bech32m.fromWords(words));
  if (raw.length < 48) throw new Error('unified encoding too short');
  const pad = raw.subarray(raw.length - 16);
  const expected = new Uint8Array(16);
  expected.set(utf8(prefix));
  if (!pad.every((v, i) => v === expected[i])) throw new Error('bad unified padding (checksum)');
  const r = new Reader(raw.subarray(0, raw.length - 16));
  const items = [];
  while (!r.done) {
    const typecode = r.compactSize();
    const len = r.compactSize();
    items.push({ typecode, data: r.bytes(len) });
  }
  return { ...meta, hrp: prefix, items };
}

// Sapling CRH^ivk: BLAKE2s-256("Zcashivk", ak || nk) truncated to 251 bits.
export function saplingIvkFromAkNk(ak, nk) {
  const h = blake2s(concat(ak, nk), { personalization: utf8('Zcashivk') });
  return leToBigInt(h) & ((1n << 251n) - 1n);
}

/**
 * Parse any supported viewing key into the incoming viewing keys we can use
 * for trial decryption:  { network, sapling?: {ivk: bigint}, orchard?: {ivk: bigint} | {fvk: {ak,nk,rivk}} }
 */
export function parseViewingKey(str) {
  str = str.trim();
  const lower = str.toLowerCase();
  if (lower.startsWith('uivk') || lower.startsWith('uview')) {
    const u = decodeUnified(lower);
    const out = { network: u.network, kind: u.kind, receivers: [] };
    for (const { typecode, data } of u.items) {
      if (typecode === 3) {
        if (u.kind === 'uivk') {
          if (data.length !== 64) throw new Error('bad orchard ivk length');
          out.orchard = { ivk: leToBigInt(data.subarray(32, 64)), dk: data.subarray(0, 32) };
        } else {
          if (data.length !== 96) throw new Error('bad orchard fvk length');
          const fvk = { ak: data.subarray(0, 32), nk: data.subarray(32, 64), rivk: data.subarray(64, 96) };
          out.orchard = { fvk, ivk: orchardIvkFromFvk(fvk) };
        }
        out.receivers.push('orchard');
      } else if (typecode === 2) {
        if (u.kind === 'uivk') {
          if (data.length !== 64) throw new Error('bad sapling ivk length');
          out.sapling = { ivk: leToBigInt(data.subarray(32, 64)) };
        } else {
          if (data.length !== 128) throw new Error('bad sapling fvk length');
          out.sapling = { ivk: saplingIvkFromAkNk(data.subarray(0, 32), data.subarray(32, 64)) };
        }
        out.receivers.push('sapling');
      } else if (typecode === 0) {
        out.receivers.push('transparent');
      }
    }
    return out;
  }
  if (lower.startsWith('zxviews') || lower.startsWith('zxviewtestsapling')) {
    const { prefix, words } = bech32.decode(lower, 10000);
    const d = bech32.fromWords(words);
    if (d.length !== 169) throw new Error('bad Sapling extended FVK length');
    const ak = d.subarray(41, 73), nk = d.subarray(73, 105);
    return {
      network: prefix === 'zxviews' ? 'main' : 'test', kind: 'sapling-efvk', receivers: ['sapling'],
      sapling: { ivk: saplingIvkFromAkNk(ak, nk) },
    };
  }
  if (lower.startsWith('zivks') || lower.startsWith('zivktestsapling')) {
    const { prefix, words } = bech32.decode(lower, 10000);
    const d = bech32.fromWords(words);
    return { network: prefix === 'zivks' ? 'main' : 'test', kind: 'sapling-ivk', receivers: ['sapling'], sapling: { ivk: leToBigInt(d) } };
  }
  throw new Error('Unsupported viewing key. Use a unified viewing key (uview1… / uivk1…) or a Sapling key (zxviews1…).');
}

/** Classify a Zcash address. Returns { type, network, shielded, receivers } or throws. */
export function classifyAddress(addr) {
  addr = addr.trim();
  const lower = addr.toLowerCase();
  if (/^(u|utest)1/.test(lower)) {
    const u = decodeUnified(lower);
    if (u.kind !== 'address') throw new Error('not an address');
    const receivers = u.items.map((i) => ({ 0: 'p2pkh', 1: 'p2sh', 2: 'sapling', 3: 'orchard' }[i.typecode] || `unknown-${i.typecode}`));
    return { type: 'unified', network: u.network, shielded: receivers.some((r) => r === 'sapling' || r === 'orchard'), receivers };
  }
  if (/^(zs|ztestsapling)1/.test(lower)) {
    const { prefix, words } = bech32.decode(lower, 200);
    if (bech32.fromWords(words).length !== 43) throw new Error('bad sapling address');
    return { type: 'sapling', network: prefix === 'zs' ? 'main' : 'test', shielded: true, receivers: ['sapling'] };
  }
  if (/^tex1|^textest1/.test(lower)) {
    bech32m.decode(lower, 200);
    return { type: 'tex', network: lower.startsWith('tex1') ? 'main' : 'test', shielded: false, receivers: ['p2pkh'] };
  }
  if (/^t[1m23]/.test(addr)) {
    const d = base58check.decode(addr);
    if (d.length !== 22) throw new Error('bad transparent address');
    const pfx = (d[0] << 8) | d[1];
    const map = { 0x1cb8: ['p2pkh', 'main'], 0x1cbd: ['p2sh', 'main'], 0x1d25: ['p2pkh', 'test'], 0x1cba: ['p2sh', 'test'] };
    const m = map[pfx];
    if (!m) throw new Error('unknown transparent prefix');
    return { type: 'transparent', network: m[1], shielded: false, receivers: [m[0]] };
  }
  throw new Error('Not a recognised Zcash address');
}
