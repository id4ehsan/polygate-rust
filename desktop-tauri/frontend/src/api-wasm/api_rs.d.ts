/* tslint:disable */
/* eslint-disable */

export function atPath(base: string, path: string): string;

/**
 * `atPath` over the binary wire.
 */
export function atPathWire(len: number): number;

export function authHeaders(token: string): string;

/**
 * `authHeaders` over the binary wire.
 */
export function authHeadersWire(len: number): number;

export function cancelledError(): string;

/**
 * `cancelledError` over the binary wire.
 */
export function cancelledErrorWire(len: number): number;

export function hasTokenValue(token: string): string;

/**
 * `hasTokenValue` over the binary wire.
 */
export function hasTokenValueWire(len: number): number;

export function initFromLocation(hash: string, href: string, pathname: string, search: string): string;

/**
 * `initFromLocation` over the binary wire.
 */
export function initFromLocationWire(len: number): number;

export function interpretResponse(status: number, ok: boolean, text: string): string;

/**
 * `interpretResponse` over the binary wire.
 */
export function interpretResponseWire(len: number): number;

export function isCancelledStatus(status: string): string;

/**
 * `isCancelledStatus` over the binary wire.
 */
export function isCancelledStatusWire(len: number): number;

export function planRequest(base: string, token: string, path: string, body: string): string;

/**
 * `planRequest` over the binary wire.
 */
export function planRequestWire(len: number): number;

/**
 * The address of an argument buffer of `len` bytes.
 */
export function rustAnythingWireIn(len: number): number;

/**
 * This module's memory, where `index.cjs` reads and writes the wire buffers.
 */
export function rustAnythingWireMemory(): any;

/**
 * The address of the last result.
 */
export function rustAnythingWireOut(): number;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly atPath: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly atPathWire: (a: number) => [number, number, number];
    readonly authHeaders: (a: number, b: number) => [number, number, number, number];
    readonly authHeadersWire: (a: number) => [number, number, number];
    readonly cancelledError: () => [number, number, number, number];
    readonly cancelledErrorWire: (a: number) => [number, number, number];
    readonly hasTokenValue: (a: number, b: number) => [number, number, number, number];
    readonly hasTokenValueWire: (a: number) => [number, number, number];
    readonly initFromLocation: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly initFromLocationWire: (a: number) => [number, number, number];
    readonly interpretResponse: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly interpretResponseWire: (a: number) => [number, number, number];
    readonly isCancelledStatus: (a: number, b: number) => [number, number, number, number];
    readonly isCancelledStatusWire: (a: number) => [number, number, number];
    readonly planRequest: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly planRequestWire: (a: number) => [number, number, number];
    readonly rustAnythingWireIn: (a: number) => number;
    readonly rustAnythingWireMemory: () => any;
    readonly rustAnythingWireOut: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
