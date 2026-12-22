// Type-only extract of original-latest/backend/qwenwork-autogen.ts
// (0.8.0-beta.3) for the dashboard's `import type {QwenAutoGenSnapshot}`
// (src/qwenwork-signup.tsx). The upstream module is backend runtime code
// and must not be bundled; only these shapes cross. Keep in step with
// upstream on resync.
import type { QwenAutoGenConfig } from './types';

export type QwenAutoGenStatus = 'idle' | 'running' | 'paused' | 'stopping' | 'stopped' | 'completed' | 'failed';

export type QwenAutoGenEvent = {
  id: number;
  ts: number;
  level: 'info' | 'warn' | 'error';
  message: string;
};

export type QwenAutoGenSnapshot = {
  status: QwenAutoGenStatus;
  reason: string;
  runId: string;
  config: QwenAutoGenConfig;
  counts: {
    attempts: number;
    completedAttempts: number;
    succeeded: number;
    failed: number;
    consecutiveFailures: number;
  };
  active: number;
  events: QwenAutoGenEvent[];
  startedAt: number;
  finishedAt: number;
};
