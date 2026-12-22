// Type-only shim for backend/logbook.ts (copied for its Level/
// LogEntry types). The real state/db lives in the Rust backend.
export declare const db: {
  exec(sql: string): void;
  prepare(sql: string): { run(...args: unknown[]): unknown };
  query(sql: string): { run(...args: unknown[]): unknown; get(...args: unknown[]): any; all(...args: unknown[]): any[] };
};
export declare function redactError(message: string, max?: number): string;
