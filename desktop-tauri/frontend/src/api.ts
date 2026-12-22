// Tauri-copy replacement for original/src/api.ts (ADR-015): the logic is
// the Rust port in rust/api-rs, rebuilt for the wasm *web* target into
// ./api-wasm/ (wasm-bindgen --target web; see ../../README.md for the
// rebuild commands). This shim only supplies browser globals
// (location/sessionStorage/history/fetch) and the ApiError class, exactly
// like rust/api-rs/shim/api.ts; every decision is made in Rust.
//
// The web target normally loads async, but api.ts exports BASE/token
// synchronously at import. Vite inlines the .wasm as a data URL
// (vite.config.ts assetsInlineLimit), so initSync() can run here and the
// public API stays the original's.
import {
  initSync,
  initFromLocation,
  atPath,
  hasTokenValue,
  planRequest,
  interpretResponse,
  cancelledError,
  isCancelledStatus,
} from './api-wasm/api_rs.js';
import wasmDataUrl from './api-wasm/api_rs_bg.wasm?inline';

const b64 = String(wasmDataUrl).split(',')[1] || '';
const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
initSync({ module: bytes });

// Structured values cross as JSON text with the same one-key markers
// rust/api-rs/index.cjs uses ($undefined, $num, $utf16, ...); this is the
// subset reachable from api()'s body argument and Rust's results.
const MARKERS = ['$undefined', '$utf16', '$num', '$bigint', '$date', '$regexp', '$bytes', '$buffer', '$map', '$set', '$object'];
const single = (v: any, key: string) => v !== null && typeof v === 'object' && Object.keys(v).length === 1 && key in v;
const enc = (v: any, key = '', skipToJson = false): any => {
  if (v === undefined) return { $undefined: true };
  if (typeof v === 'bigint') return { $bigint: String(v) };
  if (typeof v === 'number') return Number.isFinite(v) && !Object.is(v, -0) ? v : { $num: Object.is(v, -0) ? '-0' : String(v) };
  if (typeof v === 'string' && !(v as any).isWellFormed()) return { $utf16: Array.from({ length: v.length }, (_, i) => v.charCodeAt(i)) };
  if (v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x, i) => enc(x, String(i)));
  if (v instanceof Date) return { $date: Number.isNaN(v.getTime()) ? 'Invalid' : v.toISOString() };
  if (v instanceof RegExp) return { $regexp: { source: v.source, flags: v.flags } };
  if (v instanceof Uint8Array) return { $bytes: Array.from(v) };
  if (v instanceof Map) return { $map: [...v].map(([k, x]) => [enc(k), enc(x)]) };
  if (v instanceof Set) return { $set: [...v].map(x => enc(x)) };
  if (!skipToJson && typeof v.toJSON === 'function') return enc(v.toJSON(key), key, true);
  const plain = Object.fromEntries(Object.entries(v).filter(([, x]) => typeof x !== 'function').map(([k, x]) => [k, enc(x, k)]));
  return Object.keys(plain).length === 1 && MARKERS.includes(Object.keys(plain)[0]) ? { $object: plain } : plain;
};
const fromUnits = (units: number[]) => {
  let out = '';
  for (let i = 0; i < units.length; i += 8192) out += String.fromCharCode.apply(null, units.slice(i, i + 8192));
  return out;
};
const revive = (v: any): any => Array.isArray(v) ? v.map(revive)
  : v !== null && typeof v === 'object'
    ? (single(v, '$object') && v.$object !== null && typeof v.$object === 'object' && !Array.isArray(v.$object)
        ? Object.fromEntries(Object.entries(v.$object).map(([k, x]) => [k, revive(x)]))
      : single(v, '$undefined') ? undefined
      : single(v, '$utf16') ? fromUnits(v.$utf16)
      : single(v, '$num') ? Number(v.$num)
      : single(v, '$bigint') ? BigInt(v.$bigint)
      : single(v, '$date') ? new Date(v.$date)
      : single(v, '$regexp') && v.$regexp !== null && typeof v.$regexp === 'object' ? new RegExp(v.$regexp.source, v.$regexp.flags)
      : single(v, '$bytes') ? Uint8Array.from(v.$bytes)
      : single(v, '$buffer') ? Uint8Array.from(v.$buffer)
      : single(v, '$map') ? new Map(v.$map.map(([k, x]: any) => [revive(k), revive(x)]))
      : single(v, '$set') ? new Set(v.$set.map(revive))
      : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, revive(x)])))
    : v;
const decode = (text: string) => { const value = JSON.parse(text); return text.includes('"$') ? revive(value) : value; };
const encode = (v: unknown) => JSON.stringify(enc(v));

const init = decode(initFromLocation(location.hash, location.href, location.pathname, location.search));
let token: string = init.token;
sessionStorage.removeItem('polygate-token');
if (init.replaceHash) history.replaceState(null, '', init.replaceUrl);

export const BASE: string = init.base;
export const at = (path: string): string => decode(atPath(BASE, path));
export const hasToken = (): boolean => decode(hasTokenValue(token));
export const dropToken = () => { token = ''; };
export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message); }
}
export const CANCELLED = 499;
export const isCancelled = (e: unknown) => e instanceof ApiError && decode(isCancelledStatus(encode(e.status)));

export async function api(path: string, body?: unknown, signal?: AbortSignal) {
  const plan = decode(planRequest(BASE, token, path, encode(body)));
  let r: Response;
  try {
    r = await fetch(plan.url, {
      method: plan.method,
      signal,
      headers: plan.headers,
      ...(plan.bodyText === null ? {} : { body: plan.bodyText }),
    });
  } catch (e) {
    if (signal?.aborted) { const c = decode(cancelledError()); throw new ApiError(c.message, c.status); }
    throw e;
  }
  if (signal?.aborted) { const c = decode(cancelledError()); throw new ApiError(c.message, c.status); }
  const text = await r.text();
  const out = decode(interpretResponse(r.status, r.ok, text));
  if (!out.ok) throw new ApiError(out.message, out.status);
  return out.data;
}
