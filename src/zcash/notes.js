// Trial decryption of Sapling outputs and Orchard actions with an incoming
// viewing key (ZIP 212 note plaintexts). Runs entirely in the browser.
import { blake2b } from '@noble/hashes/blake2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { jubjub } from '@noble/curves/misc.js';
import { concat, leToBigInt, bigIntToLe, utf8 } from './bytes.js';
import { orchardCmxMatches } from './sinsemilla.js';

import { Fp, PallasPoint, PALLAS_P, PALLAS_Q, pallasFromRepr, pallasToRepr } from './pallas.js';
export { Fp, PallasPoint, PALLAS_P, PALLAS_Q, pallasFromRepr, pallasToRepr };

// ---- Jubjub ----------------------------------------------------------------
const JUBJUB_R = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

// ---- shared ----------------------------------------------------------------
const ZERO_NONCE = new Uint8Array(12);
const NOTE_PT_LEN = 564;

function parseNotePlaintext(pt) {
  const lead = pt[0];
  if (lead !== 0x01 && lead !== 0x02 && lead !== 0x03) return null;
  const value = leToBigInt(pt.subarray(12, 20));
  return { lead, diversifier: pt.subarray(1, 12), value, rseed: pt.subarray(20, 52), memoBytes: pt.subarray(52, 564) };
}

/** Decode a 512-byte memo per ZIP 302. */
export function decodeMemo(m) {
  if (!m || !m.length) return { type: 'empty', text: '' };
  if (m[0] <= 0xf4) {
    let end = m.length;
    while (end > 0 && m[end - 1] === 0) end--;
    try { return { type: 'text', text: new TextDecoder('utf-8', { fatal: true }).decode(m.subarray(0, end)) }; }
    catch { return { type: 'binary', text: '' }; }
  }
  if (m[0] === 0xf6 && m.subarray(1).every((b) => b === 0)) return { type: 'empty', text: '' };
  return { type: 'binary', text: '' };
}

function tryAead(key, encCiphertext) {
  try {
    const pt = chacha20poly1305(key, ZERO_NONCE).decrypt(encCiphertext);
    return pt.length === NOTE_PT_LEN ? pt : null;
  } catch { return null; }
}

// Sapling: KA.Agree(ivk, epk) = [8·ivk] epk; KDF = BLAKE2b-256("Zcash_SaplingKDF", repr(ss) || epk)
export function saplingSharedSecret(ivk, epkBytes) {
  const epk = jubjub.Point.fromBytes(epkBytes);
  const k = (ivk * 8n) % JUBJUB_R;
  return epk.multiplyUnsafe(k).toBytes();
}
export function saplingKdf(sharedRepr, epkBytes) {
  return blake2b(concat(sharedRepr, epkBytes), { dkLen: 32, personalization: utf8('Zcash_SaplingKDF') });
}
export function trySaplingOutput(ivk, out) {
  let key;
  try { key = saplingKdf(saplingSharedSecret(ivk, out.epk), out.epk); } catch { return null; }
  const pt = tryAead(key, out.encCiphertext);
  return pt && parseNotePlaintext(pt);
}

// Orchard: KA.Agree(ivk, epk) = [ivk] epk; KDF = BLAKE2b-256("Zcash_OrchardKDF", repr(ss) || ephemeralKey)
export function orchardSharedSecret(ivk, epkBytes) {
  const epk = pallasFromRepr(epkBytes);
  if (epk.equals(PallasPoint.ZERO)) throw new Error('identity epk');
  return pallasToRepr(epk.multiply(ivk));
}
export function orchardKdf(sharedRepr, epkBytes) {
  return blake2b(concat(sharedRepr, epkBytes), { dkLen: 32, personalization: utf8('Zcash_OrchardKDF') });
}
export function tryOrchardAction(ivk, act) {
  let key;
  try { key = orchardKdf(orchardSharedSecret(ivk, act.epk), act.epk); } catch { return null; }
  const pt = tryAead(key, act.encCiphertext);
  return pt && parseNotePlaintext(pt);
}

/**
 * Trial-decrypt every shielded output of a parsed tx with the given keys.
 * keys: { sapling?: {ivk}, orchard?: {ivk} }
 * returns [{ pool, index, value (zatoshi bigint), memo: {type,text} }]
 */
export function decryptTransaction(tx, keys) {
  const found = [];
  if (keys.sapling) {
    tx.saplingOutputs.forEach((o, index) => {
      const n = trySaplingOutput(keys.sapling.ivk, o);
      if (n) found.push({ pool: 'sapling', index, value: n.value, memo: decodeMemo(n.memoBytes), commitmentValid: null });
    });
  }
  if (keys.orchard && keys.orchard.ivk) {
    tx.orchardActions.forEach((a, index) => {
      const n = tryOrchardAction(keys.orchard.ivk, a);
      if (n) {
        // Recompute the note commitment: a sender could otherwise put a fake
        // amount in the ciphertext that differs from the committed value.
        let commitmentValid = false;
        try { commitmentValid = orchardCmxMatches(n, keys.orchard.ivk, a.nf, a.cmx); } catch { /* invalid */ }
        found.push({ pool: 'orchard', index, value: n.value, memo: decodeMemo(n.memoBytes), commitmentValid });
      }
    });
  }
  if (keys.orchard && keys.orchard.ivk) {
    // Ironwood pool (NU6.3+): same Orchard keys and action encoding, lead byte 0x03.
    tx.ironwoodActions.forEach((a, index) => {
      const n = tryOrchardAction(keys.orchard.ivk, a);
      if (n) found.push({ pool: 'ironwood', index, value: n.value, memo: decodeMemo(n.memoBytes), commitmentValid: null });
    });
  }
  return found;
}
