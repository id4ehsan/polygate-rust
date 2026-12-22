// Type-only extract of original-latest/backend/workbuddy.ts (0.8.0-beta.3)
// for the dashboard's `import type {inspectWorkbuddy}`
// (src/workbuddy-area.tsx, which uses Awaited<ReturnType<...>> as the
// /admin/{qwenwork,workbuddy}/inspect response shape). Catalog rows are
// the return shape of upstream parseWorkbuddyCatalog/workbuddyCatalog;
// health is the object upstream inspectWorkbuddy returns. The upstream
// module is backend runtime code and must not be bundled; this declare
// has no runtime. Keep in step with upstream on resync.
import type { Provider } from './types';

export type WorkbuddyCatalogRow = {
  id: string;
  name: string;
  region: 'Global' | 'CN' | 'Default';
  context_length: number;
  maxOutput: number;
  reasoning: boolean;
  tool_call: boolean;
  modalities?: { input: string[] };
  paidVariantOf: string;
  credits: string;
  promo: string;
  promoCredits: string;
  tier: string;
  vendor: string;
};

export declare function inspectWorkbuddy(p: Provider): Promise<{
  catalog: WorkbuddyCatalogRow[];
  health: {
    healthy: number;
    total: number;
    lowCredit: number;
    zeroCredit: number;
    reauth: number;
    cn: boolean;
    global: boolean;
  };
}>;
