// Validates the crypto core against the official zcash-test-vectors.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { hexToBytes, bytesToHex, leToBigInt } from '../src/zcash/bytes.js';
import { f4jumble, f4jumbleInv, decodeUnified, parseViewingKey, saplingIvkFromAkNk } from '../src/zcash/unified.js';
import { orchardSharedSecret, orchardKdf, saplingSharedSecret, saplingKdf, tryOrchardAction, trySaplingOutput } from '../src/zcash/notes.js';
import { parseTransaction } from '../src/zcash/tx.js';

const load = (n) => {
  const d = JSON.parse(String(fs.readFileSync(new URL(`./vectors/${n}.json`, import.meta.url))).replace(/([\[,]\s*)(\d{16,})(?=\s*[,\]])/g, (m, a, b) => `${a}"${b}"`));
  const cols = d[1][0].split(', ');
  return d.slice(2).map((row) => Object.fromEntries(cols.map((c, i) => [c, row[i]])));
};
let n = 0;
const ok = (name) => { n++; };

for (const v of load('f4jumble')) {
  const m = hexToBytes(v.normal);
  assert.equal(bytesToHex(f4jumble(m)), v.jumbled); assert.equal(bytesToHex(f4jumbleInv(hexToBytes(v.jumbled))), v.normal); ok();
}
console.log('f4jumble ok');

for (const v of load('unified_incoming_viewing_keys')) {
  const k = parseViewingKey(v.unified_ivk);
  if (v.orchard_ivk_bytes) assert.equal(bytesToHex(k.orchard.dk) + bytesToHex(bigToLe(k.orchard.ivk)), v.orchard_ivk_bytes);
  if (v.sapling_ivk_bytes) assert.equal(k.sapling.ivk, leToBigInt(hexToBytes(v.sapling_ivk_bytes).subarray(32)));
  ok();
}
function bigToLe(x) { const o = new Uint8Array(32); for (let i = 0; i < 32; i++) { o[i] = Number(x & 0xffn); x >>= 8n; } return o; }
console.log('uivk ok');

for (const v of load('unified_full_viewing_keys')) {
  const k = parseViewingKey(v.unified_fvk);
  if (v.sapling_fvk_bytes) assert.ok(k.sapling.ivk > 0n);
  ok();
}
console.log('ufvk parse ok');

for (const v of load('sapling_zip32')) {
  assert.equal(saplingIvkFromAkNk(hexToBytes(v.ak), hexToBytes(v.nk)), leToBigInt(hexToBytes(v.ivk))); ok();
}
console.log('sapling ivk ok');

for (const v of load('orchard_note_encryption')) {
  const ivk = leToBigInt(hexToBytes(v.incoming_viewing_key).subarray(32));
  const epk = hexToBytes(v.ephemeral_key);
  assert.equal(bytesToHex(orchardSharedSecret(ivk, epk)), v.shared_secret);
  assert.equal(bytesToHex(orchardKdf(hexToBytes(v.shared_secret), epk)), v.k_enc);
  const n2 = tryOrchardAction(ivk, { epk, encCiphertext: hexToBytes(v.c_enc) });
  assert.ok(n2, 'orchard decrypt'); assert.equal(n2.value, BigInt(v.v));
  assert.equal(tryOrchardAction(ivk + 1n, { epk, encCiphertext: hexToBytes(v.c_enc) }), null);
  ok();
}
console.log('orchard note decryption ok');

for (const v of load('sapling_note_encryption')) {
  const ivk = leToBigInt(hexToBytes(v.ivk));
  const epk = hexToBytes(v.epk);
  assert.equal(bytesToHex(saplingSharedSecret(ivk, epk)), v.shared_secret);
  assert.equal(bytesToHex(saplingKdf(hexToBytes(v.shared_secret), epk)), v.k_enc);
  const n2 = trySaplingOutput(ivk, { epk, encCiphertext: hexToBytes(v.c_enc) });
  assert.ok(n2, 'sapling decrypt'); assert.equal(n2.value, BigInt(v.v));
  ok();
}
console.log('sapling note decryption ok');

let withOrchard = 0, withSapling = 0;
for (const v of load('zip_0244')) {
  const tx = parseTransaction(hexToBytes(v.tx));
  assert.equal(tx.txid, bytesToHex(hexToBytes(v.txid).reverse()), 'txid');
  if (tx.orchardActions.length) withOrchard++; if (tx.saplingOutputs.length) withSapling++;
  ok();
}
console.log(`zip244 tx parse + txid ok (orchard:${withOrchard}, sapling:${withSapling})`);
console.log(`ALL ${n} VECTOR CHECKS PASSED`);

// UFVK -> derived Orchard/Sapling ivk must equal the UIVK of the same account.
{
  const fv = load('unified_full_viewing_keys'), iv = load('unified_incoming_viewing_keys');
  let cross = 0;
  for (const f of fv) {
    const i = iv.find((x) => x.root_seed === f.root_seed && String(x.account) === String(f.account));
    if (!i) continue;
    const kf = parseViewingKey(f.unified_fvk), ki = parseViewingKey(i.unified_ivk);
    if (kf.orchard && ki.orchard) { assert.equal(kf.orchard.ivk, ki.orchard.ivk); cross++; }
    if (kf.sapling && ki.sapling) { assert.equal(kf.sapling.ivk, ki.sapling.ivk); cross++; }
  }
  console.log(`UFVK→ivk matches UIVK for ${cross} key pairs`);
}
