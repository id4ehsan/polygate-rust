// Tauri-copy replacement for original/src/agent-logic.ts (ADR-015): the
// logic is the Rust port in rust/agent-logic-rs, rebuilt for the wasm
// *web* target into ./agent-logic-wasm/ (wasm-bindgen --target web).
// This shim only supplies the browser clock/timers for snapshotRepair,
// object identity for clearSubmitted, and the original API surface
// (types, MODES/AGENT_FONTS constants, reconnectConsistency /
// snapshotRepair closures); every decision is made in Rust.
//
// Vite inlines the .wasm as a data URL (vite.config.ts
// assetsInlineLimit), so initSync() can run here and the exports stay
// synchronous, like the original's.
import * as wasm from './agent-logic-wasm/agent_logic_rs.js';
import wasmDataUrl from './agent-logic-wasm/agent_logic_rs_bg.wasm?inline';

const b64 = String(wasmDataUrl).split(',')[1] || '';
const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
wasm.initSync({ module: bytes });

// Structured values cross as JSON text with the same one-key markers
// rust/agent-logic-rs/index.cjs uses ($undefined, $num, $utf16, ...).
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
// Rust returns JSON text for structured results and plain strings for
// string results; the wrappers below know which is which.

export type { AgentFile } from '../backend/agent-attachments';
import type { AgentFile } from '../backend/agent-attachments';

export type Mode = 'ask' | 'accept-edits' | 'plan' | 'rules' | 'full';
export const MODES: { id: Mode; label: string }[] = decode(wasm.modes());
export const modeLabel = (id: string): string => wasm.modeLabel(id);

export type ToolStatus = 'preparing' | 'running' | 'done' | 'failed';
export type Item =
  | { kind: 'user'; key: string; text: string; files?: AgentFile[]; skills?: { id: string; name: string }[] }
  | { kind: 'queued'; key: string; text: string; files?: AgentFile[]; skills?: { id: string; name: string }[] }
  | { kind: 'text'; key: string; text: string }
  | { kind: 'reasoning'; key: string; text: string; done: boolean }
  | { kind: 'tool'; key: string; name: string; input?: any; metadata?: any; status: ToolStatus; output?: string; error?: string }
  | { kind: 'note'; key: string; tone: 'info' | 'warn' | 'bad'; text: string }
  | { kind: 'changes'; key: string; message: string; files: FileChange[]; undoable: boolean; why?: string };
export type Approval = { id: string; action: string; resources: string[]; note: string; input?: unknown };
export type FileChange = { file: string; status: string; additions: number; deletions: number; patch: string };
export type Turn = { message: string; at: number; files: FileChange[]; undoable?: boolean; why?: string };

export function withChanges(items: Item[], turns: Turn[]): Item[] {
  return decode(wasm.withChanges(encode(items), encode(turns)));
}
export function fromHistory(messages: any[]): Item[] {
  return decode(wasm.fromHistory(encode(messages)));
}
export const fromInbox = (list: any[]): Item[] => decode(wasm.fromInbox(encode(list)));
export const isQueued = (i: Item): i is Extract<Item, { kind: 'queued' }> => wasm.isQueued(encode(i));
// Object identity (current === submitted for arrays) cannot cross the
// wasm boundary, so the shim computes it and Rust decides the rest.
export const clearSubmitted = <T,>(current: T, submitted: T, empty: T, revision: number, submittedRevision: number): T =>
  decode(wasm.clearSubmitted(encode(current), encode(submitted), encode(empty), revision, submittedRevision, current === submitted));
export const currentTrustReport = <T extends { folder: string }>(report: T, request: number, current: number): T | null =>
  decode(wasm.currentTrustReport(encode(report), request, current));
export function snapshotEvents(snapshot: Item[], events: any[]): { events: any[]; refresh: boolean } {
  return decode(wasm.snapshotEvents(encode(snapshot), encode(events)));
}
export type SnapshotBoundary = { epoch: string; before: number; after: number; stream: number; connected: boolean; interrupted: boolean };
// The closure's state is the plain-JSON state Rust transitions; the shim
// only holds it between calls.
export function reconnectConsistency() {
  let state: unknown = decode(wasm.reconnectNew());
  return {
    begin(): number {
      const out = decode(wasm.reconnectBegin(encode(state)));
      state = out.state;
      return out.generation;
    },
    invalidate(clear = false): number {
      const out = decode(wasm.reconnectInvalidate(encode(state), clear));
      state = out.state;
      return out.generation;
    },
    receive(event: any): { event?: any; refresh: boolean } {
      const out = decode(wasm.reconnectReceive(encode(state), encode(event)));
      state = out.state;
      return out.result;
    },
    install(request: number, snapshot: Item[], boundary: SnapshotBoundary): { events: any[]; refresh: boolean } | null {
      const out = decode(wasm.reconnectInstall(encode(state), request, encode(snapshot), encode(boundary)));
      state = out.state;
      return out.result;
    },
  };
}
// The shim supplies Date.now/setTimeout/clearTimeout; Rust decides when
// to arm (wait) and whether firing refreshes.
export function snapshotRepair(refresh: () => void, clock = {
  now: () => Date.now(),
  set: (fn: () => void, delay: number): unknown => setTimeout(fn, delay),
  clear: (timer: unknown) => clearTimeout(timer as ReturnType<typeof setTimeout>),
}) {
  let state: unknown = decode(wasm.repairNew());
  let timer: unknown;
  const apply = (out: { state: unknown; wait: number | null }) => {
    state = out.state;
    if (timer !== undefined) clock.clear(timer);
    timer = undefined;
    if (out.wait !== null) {
      timer = clock.set(() => {
        timer = undefined;
        const fired = decode(wasm.repairFire(encode(state)));
        state = fired.state;
        if (fired.refresh) refresh();
      }, out.wait);
    }
  };
  return {
    delta() { apply(decode(wasm.repairDelta(encode(state), clock.now()))); },
    request(immediate = false) { apply(decode(wasm.repairRequest(encode(state), immediate, clock.now()))); },
    begin() { apply(decode(wasm.repairBegin(encode(state)))); },
    complete(ambiguous: boolean) { apply(decode(wasm.repairComplete(encode(state), ambiguous, clock.now()))); },
    failed() { apply(decode(wasm.repairFailed(encode(state), clock.now()))); },
    dispose() { apply(decode(wasm.repairDispose(encode(state)))); },
  };
}
export function applyEvent(items: Item[], e: any): Item[] {
  return decode(wasm.applyEvent(encode(items), encode(e)));
}
export function approvalTitle(action: string): string {
  return wasm.approvalTitle(action);
}
export function toolSubject(name: string, input: any, folder = ''): string {
  return decode(wasm.toolSubject(name, encode(input), folder));
}
export function undoBlocked(items: Item[]): Map<string, string> {
  return decode(wasm.undoBlocked(encode(items)));
}
type PickModel = { id: string; name: string; provider: string; usable: boolean };
export function modelProviders<T extends PickModel>(models: T[]): { name: string; count: number; usable: number }[] {
  return decode(wasm.modelProviders(encode(models)));
}
export function matchModels<T extends PickModel>(models: T[], provider: string, query: string): T[] {
  return decode(wasm.matchModels(encode(models), provider, query));
}
export const folderName = (folder: string): string => wasm.folderName(folder);

export type Tool = Extract<Item, { kind: 'tool' }>;
export type Thought = Extract<Item, { kind: 'reasoning' }>;
export type Block = Exclude<Item, Tool | Thought> | { kind: 'steps'; key: string; tools: Tool[]; thoughts: Thought[]; items: (Tool | Thought)[] };
export function blocks(items: Item[]): Block[] {
  return decode(wasm.blocks(encode(items)));
}
export type StepKind = 'run' | 'read' | 'edit' | 'search' | 'web' | 'agent' | 'todo' | 'other';
export const stepKind = (name: string): StepKind => wasm.stepKind(name) as StepKind;
export function stepsParts(tools: Tool[]): { kind: StepKind; text: string }[] {
  return decode(wasm.stepsParts(encode(tools)));
}
export const failedNote = (tools: Tool[]): string => wasm.failedNote(encode(tools));
export function stepsSummary(tools: Tool[]): string {
  return wasm.stepsSummary(encode(tools));
}
export type Todo = { content: string; status: 'pending' | 'in_progress' | 'completed' | 'cancelled' };
export function latestTodos(items: Item[]): Todo[] {
  return decode(wasm.latestTodos(encode(items)));
}

export type LibrarySkill = { id: string; name: string; description: string; text: string; auto: boolean };
export function parseSkillFile(text: string, file: string): Omit<LibrarySkill, 'id'> {
  return decode(wasm.parseSkillFile(text, file));
}

export type SkillPick = { id: string; name: string };
export type SkillOffer = { running: boolean; skills: { id: string; name: string; description: string; auto: boolean; source: 'polygate' | 'builtin' }[]; templates: { id: string; kind: 'command' | 'skill'; name: string; text: string }[] };
export type MenuChoice = { kind: 'skill'; skill: SkillPick } | { kind: 'template'; text: string };
export type MenuEntry = { key: string; title: string; detail: string; tag: string; choice: MenuChoice };
export const slashQuery = (value: string): string | null => decode(wasm.slashQuery(value));
export function menuEntries(offer: SkillOffer, query: string, picked: SkillPick[]): MenuEntry[] {
  return decode(wasm.menuEntries(encode(offer), query, encode(picked)));
}

export type FormField = { key: string; type: string; title?: string; description?: string; required?: boolean; hidden?: boolean; default?: any; placeholder?: string; options?: { value: string; label: string; description?: string }[]; custom?: boolean; when?: { key: string; op: string; value: any }[]; minimum?: number; maximum?: number; minLength?: number; maxLength?: number; pattern?: string };
export function formChoice(field: FormField, value: any, option: string) {
  return decode(wasm.formChoice(encode(field), encode(value), option));
}
export const formActive = (f: FormField, values: Record<string, any>): boolean => wasm.formActive(encode(f), encode(values));
export const formAnswer = (fields: FormField[], values: Record<string, any>) => decode(wasm.formAnswer(encode(fields), encode(values)));
export const formReady = (fields: FormField[], values: Record<string, any>): boolean => wasm.formReady(encode(fields), encode(values));
export const splitRecommended = (label: string): { label: string; recommended: boolean } => decode(wasm.splitRecommended(label));

export const AGENT_FONTS: { id: string; label: string; family?: string; note: string }[] = decode(wasm.agentFonts());
export function agentFontVars(id: string): Record<string, string> {
  return decode(wasm.agentFontVars(id));
}
