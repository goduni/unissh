import { beforeEach, expect, it, vi } from "vitest";
import * as api from "./api";
import { clearSecretKey, prefillSecretKey, rememberSecretKey, revealSecretKey } from "./secretKey";

vi.mock("./api", () => ({
  keychainAvailable: vi.fn(),
  keychainSaveSecretKey: vi.fn(),
  keychainReadSecretKey: vi.fn(),
}));

beforeEach(() => {
  vi.resetAllMocks();
  clearSecretKey();
});

it("keeps a failed write available for prefill only", async () => {
  vi.mocked(api.keychainAvailable).mockResolvedValue(true);
  vi.mocked(api.keychainSaveSecretKey).mockRejectedValue(new Error());
  expect(await rememberSecretKey("dummy")).toBe("failed");
  expect(await prefillSecretKey()).toEqual({ status: "prefill", key: "dummy" });
  vi.mocked(api.keychainReadSecretKey).mockRejectedValue(new Error());
  expect(await revealSecretKey()).toEqual({ status: "unavailable" });
  expect(api.keychainReadSecretKey).toHaveBeenCalledWith(false);
});

it("skips unsupported writes", async () => {
  vi.mocked(api.keychainAvailable).mockResolvedValue(false);
  expect(await rememberSecretKey("dummy")).toBe("unsupported");
  expect(api.keychainSaveSecretKey).not.toHaveBeenCalled();
});

it("reveals only verified keys and retries on each request", async () => {
  const read = vi.mocked(api.keychainReadSecretKey);
  for (const status of ["missing", "inaccessible", "stale", "unsupported"] as const) {
    read.mockResolvedValueOnce({ status });
    expect(await revealSecretKey()).toEqual({ status });
  }
  read.mockResolvedValueOnce({ status: "prefill", key: "dummy" });
  expect(await revealSecretKey()).toEqual({ status: "unavailable" });
  read.mockResolvedValueOnce({ status: "current", key: "dummy" });
  expect((await revealSecretKey()).status).toBe("current");
});
