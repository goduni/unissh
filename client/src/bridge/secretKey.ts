import * as api from "@/bridge/api";

export type WriteOutcome = "saved" | "failed" | "unsupported" | "unknown";
let cached: Promise<api.KeyRead> | null = null;

// Only unlock prefill may use the process cache or a legacy Linux copy.
export function prefillSecretKey(): Promise<api.KeyRead> {
  cached ??= api.keychainReadSecretKey(true).catch(() => ({ status: "unavailable" as const }));
  return cached;
}

export async function readSecretKeyOnce() {
  const result = await prefillSecretKey();
  return "key" in result ? result.key : null;
}

export async function revealSecretKey(): Promise<api.KeyRead> {
  const result = await api.keychainReadSecretKey(false).catch(() => ({ status: "unavailable" as const }));
  return result.status === "prefill" ? { status: "unavailable" } : result;
}

export async function rememberSecretKey(key: string): Promise<WriteOutcome> {
  cached = Promise.resolve({ status: "prefill", key });
  const capable = await api.keychainAvailable().catch(() => null);
  if (capable === false) return "unsupported";
  return api.keychainSaveSecretKey(key).then(() => "saved" as const, () => "failed" as const);
}

export function clearSecretKey() {
  cached = null;
}
