// Pallas hash-to-curve (GroupHash^P) and Sinsemilla, following the Zcash
// protocol spec §5.4.1.9 and the pasta_curves reference implementation.
// Used to derive the Orchard ivk from a UFVK and to check Orchard note
// commitments (cmx) so a sender cannot fake the amount in a ciphertext.
import { blake2b } from '@noble/hashes/blake2.js';
import { Fp, PallasPoint, PALLAS_P, PALLAS_Q, pallasToRepr } from './pallas.js';
import { concat, utf8, leToBigInt, bigIntToLe } from './bytes.js';

const limbs = (l) => l.reduce((acc, v, i) => acc + (BigInt(v) << BigInt(64 * i)), 0n);
const ISO_A = limbs([0x92bb4b0b657a014bn, 0xb74134581a27a59fn, 0x49be2d7258370742n, 0x18354a2eb0ea8c9cn]);
const ISO_B = 1265n;
const Z = PALLAS_P - 13n;
const ISO = [
  [0x775f6034aaaaaaabn, 0x4081775473d8375bn, 0xe38e38e38e38e38en, 0x0e38e38e38e38e38n],
  [0x8cf863b02814fb76n, 0x0f93b82ee4b99495n, 0x267c7ffa51cf412an, 0x3509afd51872d88en],
  [0x0eb64faef37ea4f7n, 0x380af066cfeb6d69n, 0x98c7d7ac3d98fd13n, 0x17329b9ec5253753n],
  [0xeebec06955555580n, 0x8102eea8e7b06eb6n, 0xc71c71c71c71c71cn, 0x1c71c71c71c71c71n],
  [0xc47f2ab668bcd71fn, 0x9c434ac1c96b6980n, 0x5a607fcce0494a79n, 0x1d572e7ddc099cffn],
  [0x2aa3af1eae5b6604n, 0xb4abf9fb9a1fc81cn, 0x1d13bf2a7f22b105n, 0x325669becaecd5d1n],
  [0x5ad985b5e38e38e4n, 0x7642b01ad461bad2n, 0x4bda12f684bda12fn, 0x1a12f684bda12f68n],
  [0xc67c31d8140a7dbbn, 0x07c9dc17725cca4an, 0x133e3ffd28e7a095n, 0x1a84d7ea8c396c47n],
  [0x02e2be87d225b234n, 0x1765e924f7459378n, 0x303216cce1db9ff1n, 0x3fb98ff0d2ddcaddn],
  [0x93e53ab371c71c4fn, 0x0ac03e8e134eb3e4n, 0x7b425ed097b425edn, 0x025ed097b425ed09n],
  [0x5a28279b1d1b42aen, 0x5941a3a4a97aa1b3n, 0x0790bfb3506defb6n, 0x0c02c5bcca0e6b7fn],
  [0x4d90ab820b12320an, 0xd976bbfabbc5661dn, 0x573b3d7f7d681310n, 0x17033d3c60c68173n],
  [0x992d30ecfffffde5n, 0x224698fc094cf91bn, 0x0000000000000000n, 0x4000000000000000n],
].map(limbs);

const isSquare = (a) => a === 0n || Fp.pow(a, (PALLAS_P - 1n) / 2n) === 1n;

export function hashToField(domain, msg) {
  const dst = concat(utf8(domain), utf8('-pallas_XMD:BLAKE2b_SSWU_RO_'));
  const dstPrime = concat(dst, Uint8Array.of(dst.length));
  const H = (d) => blake2b(d, { dkLen: 64, personalization: new Uint8Array(16) });
  const b0 = H(concat(new Uint8Array(128), msg, Uint8Array.of(0, 128, 0), dstPrime));
  const b1 = H(concat(b0, Uint8Array.of(1), dstPrime));
  const b2 = H(concat(b0.map((v, i) => v ^ b1[i]), Uint8Array.of(2), dstPrime));
  return [b1, b2].map((b) => Fp.create(leToBigInt(Uint8Array.from(b).reverse())));
}

// Simplified SWU onto iso-Pallas (affine, not constant time — only public data).
export function sswu(u) {
  const zu2 = Fp.mul(Z, Fp.sqr(u));
  const ta = Fp.add(Fp.sqr(zu2), zu2);
  const x1 = ta === 0n ? Fp.div(ISO_B, Fp.mul(Z, ISO_A)) : Fp.div(Fp.mul(ISO_B, Fp.add(ta, 1n)), Fp.mul(ISO_A, Fp.neg(ta)));
  const g = (x) => Fp.add(Fp.add(Fp.mul(Fp.sqr(x), x), Fp.mul(ISO_A, x)), ISO_B);
  let x = x1, gx = g(x1);
  if (!isSquare(gx)) { x = Fp.mul(zu2, x1); gx = g(x); }
  let y = Fp.sqrt(gx);
  if ((u & 1n) !== (y & 1n)) y = Fp.neg(y);
  return { x, y };
}

function isoAdd(P, Q) {
  if (!P) return Q; if (!Q) return P;
  let l;
  if (P.x === Q.x) {
    if (Fp.add(P.y, Q.y) === 0n) return null;
    l = Fp.div(Fp.add(Fp.mul(3n, Fp.sqr(P.x)), ISO_A), Fp.mul(2n, P.y));
  } else l = Fp.div(Fp.sub(Q.y, P.y), Fp.sub(Q.x, P.x));
  const x = Fp.sub(Fp.sub(Fp.sqr(l), P.x), Q.x);
  return { x, y: Fp.sub(Fp.mul(l, Fp.sub(P.x, x)), P.y) };
}

export function isoMap(P) {
  if (!P) return PallasPoint.ZERO;
  const { x, y } = P; const x2 = Fp.sqr(x), x3 = Fp.mul(x2, x);
  const poly = (c3, c2, c1, c0) => Fp.add(Fp.add(Fp.add(Fp.mul(c3, x3), Fp.mul(c2, x2)), Fp.mul(c1, x)), c0);
  const numX = poly(ISO[0], ISO[1], ISO[2], ISO[3]);
  const divX = Fp.add(Fp.add(x2, Fp.mul(ISO[4], x)), ISO[5]);
  const numY = Fp.mul(poly(ISO[6], ISO[7], ISO[8], ISO[9]), y);
  const divY = poly(1n, ISO[10], ISO[11], ISO[12]);
  if (divX === 0n || divY === 0n) return PallasPoint.ZERO;
  return PallasPoint.fromAffine({ x: Fp.div(numX, divX), y: Fp.div(numY, divY) });
}

export function groupHash(domain, msg) {
  const [u0, u1] = hashToField(domain, msg);
  return isoMap(isoAdd(sswu(u0), sswu(u1)));
}

const sCache = new Map();
const S = (j) => {
  let p = sCache.get(j);
  if (!p) { p = groupHash('z.cash:SinsemillaS', bigIntToLe(BigInt(j), 4)); sCache.set(j, p); }
  return p;
};
const qCache = new Map();

// Incomplete addition: identity / equal-x cases are ⊥ (probability negligible).
function incAdd(P, Q) {
  if (P.equals(PallasPoint.ZERO) || Q.equals(PallasPoint.ZERO)) throw new Error('Sinsemilla: ⊥');
  const a = P.toAffine(), b = Q.toAffine();
  if (a.x === b.x) throw new Error('Sinsemilla: ⊥');
  return P.add(Q);
}

/** bits: array of 0/1 (spec bit order). */
export function sinsemillaHashToPoint(domain, bits) {
  let Q = qCache.get(domain);
  if (!Q) { Q = groupHash('z.cash:SinsemillaQ', utf8(domain)); qCache.set(domain, Q); }
  let acc = Q;
  for (let i = 0; i < bits.length; i += 10) {
    let m = 0;
    for (let k = 0; k < 10; k++) m |= (bits[i + k] || 0) << k;
    acc = incAdd(incAdd(acc, S(m)), acc);
  }
  return acc;
}

const rCache = new Map();
export function sinsemillaCommit(domain, bits, r) {
  let R = rCache.get(domain);
  if (!R) { R = groupHash(domain + '-r', new Uint8Array()); rCache.set(domain, R); }
  const h = sinsemillaHashToPoint(domain + '-M', bits);
  return r % PALLAS_Q === 0n ? h : h.add(R.multiply(r % PALLAS_Q));
}
export const extractP = (P) => (P.equals(PallasPoint.ZERO) ? 0n : P.toAffine().x);

export const bitsLE = (n, len) => { const out = []; for (let i = 0; i < len; i++) out.push(Number((n >> BigInt(i)) & 1n)); return out; };
const bytesBits = (b) => bitsLE(leToBigInt(b), b.length * 8);

/** Orchard Commit^ivk: derive ivk from a full viewing key (ak, nk, rivk as 32-byte LE). */
export function orchardIvkFromFvk({ ak, nk, rivk }) {
  const bits = [...bitsLE(leToBigInt(ak), 255), ...bitsLE(leToBigInt(nk), 255)];
  const ivk = extractP(sinsemillaCommit('z.cash:Orchard-CommitIvk', bits, leToBigInt(rivk)));
  if (ivk === 0n) throw new Error('invalid Orchard FVK');
  return ivk;
}

const prfExpand = (rseed, t) => blake2b(concat(rseed, t), { dkLen: 64, personalization: utf8('Zcash_ExpandSeed') });

/**
 * Recompute the Orchard note commitment x-coordinate (cmx) for a decrypted
 * note and compare it with the on-chain cmx.  rho = the action's nullifier.
 */
export function orchardCmxMatches({ diversifier, value, rseed }, ivk, rho, cmx) {
  let gd = groupHash('z.cash:Orchard-gd', diversifier);
  if (gd.equals(PallasPoint.ZERO)) gd = groupHash('z.cash:Orchard-gd', new Uint8Array());
  const pkd = gd.multiply(ivk);
  const rhoN = leToBigInt(rho);
  const rcm = leToBigInt(prfExpand(rseed, concat(Uint8Array.of(5), rho))) % PALLAS_Q;
  const psi = leToBigInt(prfExpand(rseed, concat(Uint8Array.of(9), rho))) % PALLAS_P;
  const bits = [
    ...bytesBits(pallasToRepr(gd)), ...bytesBits(pallasToRepr(pkd)),
    ...bitsLE(BigInt(value), 64), ...bitsLE(rhoN, 255), ...bitsLE(psi, 255),
  ];
  const x = extractP(sinsemillaCommit('z.cash:Orchard-NoteCommit', bits, rcm));
  return x === leToBigInt(cmx);
}
