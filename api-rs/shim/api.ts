// Thin browser shim for original/src/api.ts (ADR-015). Minimal glue only:
// it supplies the browser globals (location, sessionStorage, history,
// fetch) and the ApiError class; every decision (token/BASE derivation,
// request planning, response interpretation, cancellation) is made by
// the Rust port of adapter/api.ts (rust/api-rs, wasm-bindgen for the
// webview; rust/api-rs-napi is the same port.rs measured in Node).
// Imports the generated wrapper (../index.cjs), which encodes/decodes
// structured values for the wasm module in ../pkg/. The pkg is currently
// built for the nodejs wasm target; the Tauri webview build must rebuild
// it for the web target (wasm-bindgen --target web) — see HANDOFF.md.
import {
  initFromLocation,
  atPath,
  hasTokenValue,
  planRequest,
  interpretResponse,
  cancelledError,
  isCancelledStatus,
} from '../index.cjs';

const init = initFromLocation(location.hash, location.href, location.pathname, location.search);
let token: string = init.token;
sessionStorage.removeItem('polygate-token');
if (init.replaceHash) history.replaceState(null, '', init.replaceUrl);

export const BASE: string = init.base;
export const at = (path: string) => atPath(BASE, path);
export const hasToken = () => hasTokenValue(token);
export const dropToken = () => { token = ''; };
export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message); }
}
export const CANCELLED = 499;
export const isCancelled = (e: unknown) => e instanceof ApiError && isCancelledStatus(e.status);

export async function api(path: string, body?: unknown, signal?: AbortSignal) {
  const plan = planRequest(BASE, token, path, body);
  let r: Response;
  try {
    r = await fetch(plan.url, {
      method: plan.method,
      signal,
      headers: plan.headers,
      ...(plan.bodyText === null ? {} : { body: plan.bodyText }),
    });
  } catch (e) {
    if (signal?.aborted) { const c = cancelledError(); throw new ApiError(c.message, c.status); }
    throw e;
  }
  if (signal?.aborted) { const c = cancelledError(); throw new ApiError(c.message, c.status); }
  const text = await r.text();
  const out = interpretResponse(r.status, r.ok, text);
  if (!out.ok) throw new ApiError(out.message, out.status);
  return out.data;
}
