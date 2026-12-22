// Type-only extract of original-latest/backend/qwenwork-generator.ts
// (0.8.0-beta.3) for the dashboard's `import type {SignupJob,SignupState}`
// (src/qwenwork-signup.tsx). The upstream module is backend runtime code
// (node:child_process, browser signup driver) and must not be bundled;
// only these shapes cross. Keep in step with upstream on resync.
import type { QwenExitSource, QwenMailProvider } from './types';

export type SignupState = 'starting' | 'waiting' | 'captcha' | 'complete' | 'failed' | 'cancelled';

export type SignupJob = {
  id: string;
  kind: 'manual' | 'autogen';
  mailProvider?: QwenMailProvider;
  state: SignupState;
  source: QwenExitSource;
  exitLabel: string;
  name: string;
  email: string;
  autoCredentials: boolean;
  message: string;
  logs: string[];
  startedAt: number;
  finishedAt: number;
  uid?: string;
};
