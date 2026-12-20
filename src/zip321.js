// ZIP 321 payment request URIs.
import { base64urlnopad } from '@scure/base';
import { utf8 } from './zcash/bytes.js';

export const ZAT_PER_ZEC = 100_000_000n;

/** "1.2345" -> 123450000n (zatoshi). Throws on bad input. */
export function parseZec(str) {
  const s = String(str).trim();
  if (!/^\d+(\.\d{1,8})?$/.test(s)) throw new Error('Amount must be a positive number with at most 8 decimals');
  const [i, f = ''] = s.split('.');
  return BigInt(i) * ZAT_PER_ZEC + BigInt((f + '00000000').slice(0, 8));
}

/** 123450000n -> "1.2345" */
export function formatZec(zat) {
  zat = BigInt(zat);
  const neg = zat < 0n; if (neg) zat = -zat;
  const i = zat / ZAT_PER_ZEC, f = (zat % ZAT_PER_ZEC).toString().padStart(8, '0').replace(/0+$/, '');
  return (neg ? '-' : '') + i.toString() + (f ? '.' + f : '');
}

const qchar = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());

/**
 * Build a single-payment ZIP 321 URI.
 * memo is only included for shielded recipients (ZIP 321 forbids memos to transparent addresses).
 */
export function buildPaymentUri({ address, amountZat, memo, label, message, shielded }) {
  const params = [];
  if (amountZat != null) params.push('amount=' + formatZec(amountZat));
  if (memo && shielded) {
    const mb = utf8(memo);
    if (mb.length > 512) throw new Error('Memo is longer than 512 bytes');
    params.push('memo=' + base64urlnopad.encode(mb));
  }
  if (label) params.push('label=' + qchar(label));
  if (message) params.push('message=' + qchar(message));
  return `zcash:${address}${params.length ? '?' + params.join('&') : ''}`;
}
