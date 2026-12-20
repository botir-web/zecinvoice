import fs from 'node:fs';
import assert from 'node:assert/strict';
import { hexToBytes, bytesToHex, leToBigInt } from '../src/zcash/bytes.js';
import { groupHash, sinsemillaHashToPoint, extractP, orchardIvkFromFvk, orchardCmxMatches } from '../src/zcash/sinsemilla.js';
import { pallasToRepr } from '../src/zcash/notes.js';
const load = (n) => { const d = JSON.parse(String(fs.readFileSync(new URL(`./vectors/${n}.json`, import.meta.url))).replace(/([\[,]\s*)(\d{16,})(?=\s*[,\]])/g, (m, a, b) => `${a}"${b}"`)); const c = d[1][0].split(', '); return d.slice(2).map((r) => Object.fromEntries(c.map((k, i) => [k, r[i]]))); };
console.log(Object.keys(load('orchard_group_hash')[0]), Object.keys(load('orchard_sinsemilla')[0]));
for (const v of load('orchard_group_hash')) {
  const P = groupHash(v.domain ? Buffer.from(v.domain, 'hex').toString() : '', hexToBytes(v.msg));
  assert.equal(bytesToHex(pallasToRepr(P)), v.point);
}
console.log('group hash ok');
for (const v of load('orchard_sinsemilla')) {
  const P = sinsemillaHashToPoint(Buffer.from(v.domain, 'hex').toString(), typeof v.msg === 'string' ? Array.from(hexToBytes(v.msg)) : v.msg);
  assert.equal(extractP(P), leToBigInt(hexToBytes(v.hash)));
}
console.log('sinsemilla ok');
let t = performance.now();
for (const v of load('orchard_key_components')) {
  assert.equal(orchardIvkFromFvk({ ak: hexToBytes(v.ak), nk: hexToBytes(v.nk), rivk: hexToBytes(v.rivk) }), leToBigInt(hexToBytes(v.ivk)));
  assert.ok(orchardCmxMatches({ diversifier: hexToBytes(v.default_d), value: BigInt(v.note_v), rseed: hexToBytes(v.note_rseed) }, leToBigInt(hexToBytes(v.ivk)), hexToBytes(v.note_rho), hexToBytes(v.note_cmx)));
  assert.ok(!orchardCmxMatches({ diversifier: hexToBytes(v.default_d), value: BigInt(v.note_v) + 1n, rseed: hexToBytes(v.note_rseed) }, leToBigInt(hexToBytes(v.ivk)), hexToBytes(v.note_rho), hexToBytes(v.note_cmx)));
}
console.log('orchard ivk derivation + cmx check ok', Math.round(performance.now() - t), 'ms');
