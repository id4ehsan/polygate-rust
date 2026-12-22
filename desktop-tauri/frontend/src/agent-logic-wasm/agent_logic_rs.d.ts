/* tslint:disable */
/* eslint-disable */

export function agentFontVars(id: string): string;

/**
 * `agentFontVars` over the binary wire.
 */
export function agentFontVarsWire(len: number): number;

export function agentFonts(): string;

/**
 * `agentFonts` over the binary wire.
 */
export function agentFontsWire(len: number): number;

export function applyEvent(items: string, e: string): string;

/**
 * `applyEvent` over the binary wire.
 */
export function applyEventWire(len: number): number;

export function approvalTitle(action: string): string;

export function blocks(items: string): string;

/**
 * `blocks` over the binary wire.
 */
export function blocksWire(len: number): number;

export function clearSubmitted(current: string, submitted: string, empty: string, revision: number, submitted_revision: number, same?: boolean | null): string;

/**
 * `clearSubmitted` over the binary wire.
 */
export function clearSubmittedWire(len: number): number;

export function currentTrustReport(report: string, request: number, current: number): string;

/**
 * `currentTrustReport` over the binary wire.
 */
export function currentTrustReportWire(len: number): number;

export function failedNote(tools: string): string;

/**
 * `failedNote` over the binary wire.
 */
export function failedNoteWire(len: number): number;

export function folderName(folder: string): string;

export function formActive(f: string, values: string): boolean;

/**
 * `formActive` over the binary wire.
 */
export function formActiveWire(len: number): number;

export function formAnswer(fields: string, values: string): string;

/**
 * `formAnswer` over the binary wire.
 */
export function formAnswerWire(len: number): number;

export function formChoice(field: string, value: string, option: string): string;

/**
 * `formChoice` over the binary wire.
 */
export function formChoiceWire(len: number): number;

export function formReady(fields: string, values: string): boolean;

/**
 * `formReady` over the binary wire.
 */
export function formReadyWire(len: number): number;

export function fromEngineFiles(value: string): string;

/**
 * `fromEngineFiles` over the binary wire.
 */
export function fromEngineFilesWire(len: number): number;

export function fromHistory(messages: string): string;

/**
 * `fromHistory` over the binary wire.
 */
export function fromHistoryWire(len: number): number;

export function fromInbox(list: string): string;

/**
 * `fromInbox` over the binary wire.
 */
export function fromInboxWire(len: number): number;

export function isQueued(i: string): boolean;

/**
 * `isQueued` over the binary wire.
 */
export function isQueuedWire(len: number): number;

export function latestTodos(items: string): string;

/**
 * `latestTodos` over the binary wire.
 */
export function latestTodosWire(len: number): number;

export function matchModels(models: string, provider: string, query: string): string;

/**
 * `matchModels` over the binary wire.
 */
export function matchModelsWire(len: number): number;

export function menuEntries(offer: string, query: string, picked: string): string;

/**
 * `menuEntries` over the binary wire.
 */
export function menuEntriesWire(len: number): number;

export function modeLabel(id: string): string;

export function modelProviders(models: string): string;

/**
 * `modelProviders` over the binary wire.
 */
export function modelProvidersWire(len: number): number;

export function modes(): string;

/**
 * `modes` over the binary wire.
 */
export function modesWire(len: number): number;

export function parseSkillFile(text: string, file: string): string;

/**
 * `parseSkillFile` over the binary wire.
 */
export function parseSkillFileWire(len: number): number;

export function plainError(raw: string): string;

/**
 * `plainError` over the binary wire.
 */
export function plainErrorWire(len: number): number;

export function reconnectBegin(state: string): string;

/**
 * `reconnectBegin` over the binary wire.
 */
export function reconnectBeginWire(len: number): number;

export function reconnectInstall(state: string, request: number, snapshot: string, boundary: string): string;

/**
 * `reconnectInstall` over the binary wire.
 */
export function reconnectInstallWire(len: number): number;

export function reconnectInvalidate(state: string, clear?: boolean | null): string;

/**
 * `reconnectInvalidate` over the binary wire.
 */
export function reconnectInvalidateWire(len: number): number;

export function reconnectNew(): string;

/**
 * `reconnectNew` over the binary wire.
 */
export function reconnectNewWire(len: number): number;

export function reconnectReceive(state: string, event: string): string;

/**
 * `reconnectReceive` over the binary wire.
 */
export function reconnectReceiveWire(len: number): number;

export function repairBegin(state: string): string;

/**
 * `repairBegin` over the binary wire.
 */
export function repairBeginWire(len: number): number;

export function repairComplete(state: string, ambiguous: boolean, now: number): string;

/**
 * `repairComplete` over the binary wire.
 */
export function repairCompleteWire(len: number): number;

export function repairDelta(state: string, now: number): string;

/**
 * `repairDelta` over the binary wire.
 */
export function repairDeltaWire(len: number): number;

export function repairDispose(state: string): string;

/**
 * `repairDispose` over the binary wire.
 */
export function repairDisposeWire(len: number): number;

export function repairFailed(state: string, now: number): string;

/**
 * `repairFailed` over the binary wire.
 */
export function repairFailedWire(len: number): number;

export function repairFire(state: string): string;

/**
 * `repairFire` over the binary wire.
 */
export function repairFireWire(len: number): number;

export function repairNew(): string;

/**
 * `repairNew` over the binary wire.
 */
export function repairNewWire(len: number): number;

export function repairRequest(state: string, immediate: boolean, now: number): string;

/**
 * `repairRequest` over the binary wire.
 */
export function repairRequestWire(len: number): number;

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

export function slashQuery(value: string): string;

/**
 * `slashQuery` over the binary wire.
 */
export function slashQueryWire(len: number): number;

export function snapshotEvents(snapshot: string, events: string): string;

/**
 * `snapshotEvents` over the binary wire.
 */
export function snapshotEventsWire(len: number): number;

export function splitRecommended(label: string): string;

/**
 * `splitRecommended` over the binary wire.
 */
export function splitRecommendedWire(len: number): number;

export function stepKind(name: string): string;

export function stepsParts(tools: string): string;

/**
 * `stepsParts` over the binary wire.
 */
export function stepsPartsWire(len: number): number;

export function stepsSummary(tools: string): string;

/**
 * `stepsSummary` over the binary wire.
 */
export function stepsSummaryWire(len: number): number;

export function toolSubject(_name: string, input: string, folder?: string | null): string;

/**
 * `toolSubject` over the binary wire.
 */
export function toolSubjectWire(len: number): number;

export function undoBlocked(items: string): string;

/**
 * `undoBlocked` over the binary wire.
 */
export function undoBlockedWire(len: number): number;

export function withChanges(items: string, turns: string): string;

/**
 * `withChanges` over the binary wire.
 */
export function withChangesWire(len: number): number;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly agentFontVars: (a: number, b: number) => [number, number, number, number];
    readonly agentFontVarsWire: (a: number) => [number, number, number];
    readonly agentFonts: () => [number, number, number, number];
    readonly agentFontsWire: (a: number) => [number, number, number];
    readonly applyEvent: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly applyEventWire: (a: number) => [number, number, number];
    readonly approvalTitle: (a: number, b: number) => [number, number, number, number];
    readonly blocks: (a: number, b: number) => [number, number, number, number];
    readonly blocksWire: (a: number) => [number, number, number];
    readonly clearSubmitted: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly clearSubmittedWire: (a: number) => [number, number, number];
    readonly currentTrustReport: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly currentTrustReportWire: (a: number) => [number, number, number];
    readonly failedNote: (a: number, b: number) => [number, number, number, number];
    readonly failedNoteWire: (a: number) => [number, number, number];
    readonly folderName: (a: number, b: number) => [number, number, number, number];
    readonly formActive: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly formActiveWire: (a: number) => [number, number, number];
    readonly formAnswer: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly formAnswerWire: (a: number) => [number, number, number];
    readonly formChoice: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly formChoiceWire: (a: number) => [number, number, number];
    readonly formReady: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly formReadyWire: (a: number) => [number, number, number];
    readonly fromEngineFiles: (a: number, b: number) => [number, number, number, number];
    readonly fromEngineFilesWire: (a: number) => [number, number, number];
    readonly fromHistory: (a: number, b: number) => [number, number, number, number];
    readonly fromHistoryWire: (a: number) => [number, number, number];
    readonly fromInbox: (a: number, b: number) => [number, number, number, number];
    readonly fromInboxWire: (a: number) => [number, number, number];
    readonly isQueued: (a: number, b: number) => [number, number, number];
    readonly isQueuedWire: (a: number) => [number, number, number];
    readonly latestTodos: (a: number, b: number) => [number, number, number, number];
    readonly latestTodosWire: (a: number) => [number, number, number];
    readonly matchModels: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly matchModelsWire: (a: number) => [number, number, number];
    readonly menuEntries: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly menuEntriesWire: (a: number) => [number, number, number];
    readonly modeLabel: (a: number, b: number) => [number, number, number, number];
    readonly modelProviders: (a: number, b: number) => [number, number, number, number];
    readonly modelProvidersWire: (a: number) => [number, number, number];
    readonly modes: () => [number, number, number, number];
    readonly modesWire: (a: number) => [number, number, number];
    readonly parseSkillFile: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly parseSkillFileWire: (a: number) => [number, number, number];
    readonly plainError: (a: number, b: number) => [number, number, number, number];
    readonly plainErrorWire: (a: number) => [number, number, number];
    readonly reconnectBegin: (a: number, b: number) => [number, number, number, number];
    readonly reconnectBeginWire: (a: number) => [number, number, number];
    readonly reconnectInstall: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly reconnectInstallWire: (a: number) => [number, number, number];
    readonly reconnectInvalidate: (a: number, b: number, c: number) => [number, number, number, number];
    readonly reconnectInvalidateWire: (a: number) => [number, number, number];
    readonly reconnectNew: () => [number, number, number, number];
    readonly reconnectNewWire: (a: number) => [number, number, number];
    readonly reconnectReceive: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly reconnectReceiveWire: (a: number) => [number, number, number];
    readonly repairBegin: (a: number, b: number) => [number, number, number, number];
    readonly repairBeginWire: (a: number) => [number, number, number];
    readonly repairComplete: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly repairCompleteWire: (a: number) => [number, number, number];
    readonly repairDelta: (a: number, b: number, c: number) => [number, number, number, number];
    readonly repairDeltaWire: (a: number) => [number, number, number];
    readonly repairDispose: (a: number, b: number) => [number, number, number, number];
    readonly repairDisposeWire: (a: number) => [number, number, number];
    readonly repairFailed: (a: number, b: number, c: number) => [number, number, number, number];
    readonly repairFailedWire: (a: number) => [number, number, number];
    readonly repairFire: (a: number, b: number) => [number, number, number, number];
    readonly repairFireWire: (a: number) => [number, number, number];
    readonly repairNew: () => [number, number, number, number];
    readonly repairNewWire: (a: number) => [number, number, number];
    readonly repairRequest: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly repairRequestWire: (a: number) => [number, number, number];
    readonly rustAnythingWireIn: (a: number) => number;
    readonly rustAnythingWireMemory: () => any;
    readonly rustAnythingWireOut: () => number;
    readonly slashQuery: (a: number, b: number) => [number, number, number, number];
    readonly slashQueryWire: (a: number) => [number, number, number];
    readonly snapshotEvents: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly snapshotEventsWire: (a: number) => [number, number, number];
    readonly splitRecommended: (a: number, b: number) => [number, number, number, number];
    readonly splitRecommendedWire: (a: number) => [number, number, number];
    readonly stepKind: (a: number, b: number) => [number, number, number, number];
    readonly stepsParts: (a: number, b: number) => [number, number, number, number];
    readonly stepsPartsWire: (a: number) => [number, number, number];
    readonly stepsSummary: (a: number, b: number) => [number, number, number, number];
    readonly stepsSummaryWire: (a: number) => [number, number, number];
    readonly toolSubject: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly toolSubjectWire: (a: number) => [number, number, number];
    readonly undoBlocked: (a: number, b: number) => [number, number, number, number];
    readonly undoBlockedWire: (a: number) => [number, number, number];
    readonly withChanges: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly withChangesWire: (a: number) => [number, number, number];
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
