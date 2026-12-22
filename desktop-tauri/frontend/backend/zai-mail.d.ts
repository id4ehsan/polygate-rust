// Type-only shim: the frontend copies backend/types.ts for shared
// shapes, and ZaiMailDomain references this upstream type
// (original-latest/backend/zai-mail.ts). Runtime mail code lives in
// the Rust backend; nothing here is bundled.
export type MailDeliveryStatus = {
  domain: string; ok: boolean; zoneOk: boolean; catchAllOk: boolean; checkedAt: number;
  zone?: string; zoneStatus?: string; error?: string;
  mx: { ok: boolean | null; hosts: string[]; missing?: string[]; foreign?: string[]; error?: string } | null;
};
