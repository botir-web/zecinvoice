// Downloads the official Zcash test vectors used by the test suite.
import fs from 'node:fs';
const names = ['f4jumble', 'unified_address', 'unified_incoming_viewing_keys', 'unified_full_viewing_keys',
  'sapling_zip32', 'sapling_note_encryption', 'orchard_note_encryption', 'orchard_key_components',
  'orchard_sinsemilla', 'orchard_group_hash', 'orchard_map_to_curve', 'zip_0244', 'zip_0316'];
const dir = new URL('../test/vectors/', import.meta.url);
fs.mkdirSync(dir, { recursive: true });
for (const n of names) {
  const f = new URL(`${n}.json`, dir);
  if (fs.existsSync(f)) continue;
  const r = await fetch(`https://raw.githubusercontent.com/zcash/zcash-test-vectors/master/test-vectors/json/${n}.json`);
  if (!r.ok) throw new Error(`failed to fetch ${n}: HTTP ${r.status}`);
  fs.writeFileSync(f, await r.text());
  console.log('fetched', n);
}
