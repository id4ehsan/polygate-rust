// Type-only extract of original-latest/backend/qwenwork-options.ts (0.8.0-beta.3)
// for the dashboard's `import type {QOptions}` (src/qwenwork-controls.tsx and
// backend/types.ts Settings.qwenwork.options). The upstream module itself is
// backend runtime code (imports ./state, ./queue) and must not be bundled;
// only the shape crosses. Keep in step with upstream qDefaults on resync.
export const qDefaults={paceMs:500,rateSeconds:30,balanceMinutes:10,refreshMinutes:15,loginMinutes:5,
  effort:'auto',fallback:true};
export type QOptions=typeof qDefaults;
