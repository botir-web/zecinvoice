// Pallas curve (Orchard) helpers.
import { weierstrass } from '@noble/curves/abstract/weierstrass.js';
import { Field } from '@noble/curves/abstract/modular.js';
import { leToBigInt, bigIntToLe } from './bytes.js';

// ---- Pallas ----------------------------------------------------------------
export const PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001n;
export const PALLAS_Q = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001n;
export const Fp = Field(PALLAS_P);
export const PallasPoint = weierstrass({ p: PALLAS_P, n: PALLAS_Q, h: 1n, a: 0n, b: 5n, Gx: PALLAS_P - 1n, Gy: 2n });

export function pallasFromRepr(bytes) {
  if (bytes.length !== 32) throw new Error('bad pallas point length');
  const sign = bytes[31] >> 7;
  const xb = Uint8Array.from(bytes); xb[31] &= 0x7f;
  const x = leToBigInt(xb);
  if (x >= PALLAS_P) throw new Error('non-canonical x');
  if (x === 0n && sign === 0) return PallasPoint.ZERO;
  const y2 = Fp.add(Fp.mul(Fp.sqr(x), x), 5n);
  let y = Fp.sqrt(y2); // throws if not a square
  if (Number(y & 1n) !== sign) y = Fp.neg(y);
  return PallasPoint.fromAffine({ x, y });
}

export function pallasToRepr(P) {
  if (P.equals(PallasPoint.ZERO)) return new Uint8Array(32);
  const { x, y } = P.toAffine();
  const out = bigIntToLe(x, 32);
  out[31] |= Number(y & 1n) << 7;
  return out;
}

