// End-to-end: craft a v5 tx whose Orchard action pays a known ivk with an
// invoice memo, then verify the app pipeline finds & matches it.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hexToBytes, bigIntToLe, utf8, concat } from '../src/zcash/bytes.js';
import { PallasPoint, pallasToRepr, orchardKdf } from '../src/zcash/notes.js';
import { parseTransaction } from '../src/zcash/tx.js';
import { inspectTx, matchNotes } from '../src/verify.js';

const raw = JSON.parse(fs.readFileSync(new URL('./vectors/zip_0244.json', import.meta.url)));
const txHex = raw.slice(2).map((r) => r[0]).find((h) => parseTransaction(hexToBytes(h)).orchardActions.length);
const bytes = Uint8Array.from(hexToBytes(txHex));
const tx = parseTransaction(bytes);
const act = tx.orchardActions[0];

const ivk = 0x1234567890abcdef1234567890abcdef1234567890abcdefn, esk = 0xdeadbeefcafebaben;
const gd = PallasPoint.BASE.multiply(777n);
const pkd = gd.multiply(ivk);
const epk = pallasToRepr(gd.multiply(esk));
const shared = pallasToRepr(pkd.multiply(esk));
const key = orchardKdf(shared, epk);
const memo = new Uint8Array(512); memo.set(utf8('INV-ABC234 · Botir Studio · logo'));
const pt = concat(Uint8Array.of(2), new Uint8Array(11), bigIntToLe(25_000_000n, 8), new Uint8Array(32), memo);
const enc = chacha20poly1305(key, new Uint8Array(12)).encrypt(pt);
// splice into raw bytes at the action's position
const off = (a) => a.byteOffset - bytes.byteOffset;
bytes.set(epk, off(act.epk)); bytes.set(enc, off(act.encCiphertext));

const { notes } = inspectTx(bytes, { orchard: { ivk } });
assert.equal(notes.length, 1); assert.equal(notes[0].value, 25_000_000n);
assert.equal(notes[0].memo.text, 'INV-ABC234 · Botir Studio · logo');
// The crafted ciphertext does not match the on-chain cmx -> must be rejected as forged.
assert.equal(notes[0].commitmentValid, false);
assert.equal(matchNotes({ id: 'INV-ABC234', amountZat: '25000000' }, notes).status, 'nomatch');
const honest = notes.map((n) => ({ ...n, commitmentValid: true }));
assert.equal(matchNotes({ id: 'INV-ABC234', amountZat: '25000000' }, honest).status, 'paid');
assert.equal(matchNotes({ id: 'INV-ABC234', amountZat: '30000000' }, honest).status, 'underpaid');
assert.equal(matchNotes({ id: 'INV-ZZZZZZ', amountZat: '1' }, notes).status, 'nomatch');
assert.equal(inspectTx(bytes, { orchard: { ivk: ivk + 1n } }).notes.length, 0);
console.log('pipeline ok: decrypted', notes[0]);
