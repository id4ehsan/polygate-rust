// Type-only extract of original-latest/backend/workbuddy-accounts.ts
// (0.8.0-beta.3) for the dashboard's
// `import type {WorkbuddyAccount}` (src/workbuddy-accounts.tsx).
// Upstream defines it as ReturnType<typeof account>, where account()
// projects a BuddyAccount to the fields below; the upstream module is
// backend runtime code and must not be bundled. Keep in step on resync.
export type WorkbuddyAccount = {
  uid: string;
  name: string;
  group: string;
  remark: string;
  region: 'CN' | 'Global';
  paused: boolean;
  disabled: boolean;
  active: number;
  credits: number | null;
  total: number | null;
};
