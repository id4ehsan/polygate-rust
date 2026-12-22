// Minimal Node globals referenced by the copied backend type/shared
// files (agent-attachments Buffer, logbook process). Type-only.
declare const Buffer: {
  from(data: string, encoding: string): { length: number; toString(encoding: string): string };
};
declare const process: { env: Record<string, string | undefined> };
