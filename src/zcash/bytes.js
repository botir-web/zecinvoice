// Small byte helpers shared by the Zcash modules.

export const hexToBytes = (hex) => {
  hex = hex.trim().toLowerCase().replace(/^0x/, '');
  if (hex.length % 2) throw new Error('odd hex length');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const b = parseInt(hex.substr(i * 2, 2), 16);
    if (Number.isNaN(b)) throw new Error('bad hex');
    out[i] = b;
  }
  return out;
};

export const bytesToHex = (b) =>
  Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export const concat = (...arrs) => {
  const len = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};

export const xor = (a, b) => {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
};

export const leToBigInt = (b) => {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  return n;
};

export const bigIntToLe = (n, len) => {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) { out[i] = Number(n & 0xffn); n >>= 8n; }
  return out;
};

export const utf8 = (s) => new TextEncoder().encode(s);

/** Sequential reader for Zcash wire formats. */
export class Reader {
  constructor(bytes, pos = 0) { this.b = bytes; this.pos = pos; }
  need(n) {
    if (this.pos + n > this.b.length) throw new Error('unexpected end of data');
  }
  bytes(n) {
    this.need(n);
    const out = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  skip(n) { this.need(n); this.pos += n; }
  u8() { this.need(1); return this.b[this.pos++]; }
  u32() {
    this.need(4);
    const v = this.b[this.pos] | (this.b[this.pos + 1] << 8) | (this.b[this.pos + 2] << 16) | (this.b[this.pos + 3] << 24);
    this.pos += 4;
    return v >>> 0;
  }
  i64() {
    const v = leToBigInt(this.bytes(8));
    return v >= 1n << 63n ? v - (1n << 64n) : v;
  }
  u64() { return leToBigInt(this.bytes(8)); }
  compactSize() {
    const f = this.u8();
    if (f < 0xfd) return f;
    if (f === 0xfd) { const v = this.b[this.pos] | (this.b[this.pos + 1] << 8); this.skip(2); return v; }
    if (f === 0xfe) return this.u32();
    const v = this.u64();
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('compactSize too large');
    return Number(v);
  }
  get done() { return this.pos >= this.b.length; }
}

export const writeCompactSize = (n) => {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  return concat(Uint8Array.of(0xfe), bigIntToLe(BigInt(n), 4));
};
