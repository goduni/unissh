import { describe, expect, it, vi } from "vitest";
import { ItemType, type ItemInfo, type ServerStatus, type VaultInfo } from "@/bridge/types";
import {
  pickIdentityVault,
  refreshIdentityVault,
  resolveIdentityItems,
} from "./identityVault";

const localVault = (vaultId: string): VaultInfo => ({
  vaultId,
  name: vaultId,
  syncTarget: "local",
  syncTenant: null,
});

const cloudVault = (vaultId: string, spaceId: string): VaultInfo => ({
  vaultId,
  name: vaultId,
  syncTarget: "cloud",
  syncTenant: spaceId,
});

const serverWithSpace = (spaceId: string, role: "admin" | "member"): ServerStatus => ({
  serverId: `srv-${spaceId}`,
  connected: true,
  active: true,
  hasSession: true,
  baseUrl: "https://sync.example",
  instanceId: null,
  accountId: null,
  deviceId: null,
  handle: "alice",
  owned: role === "admin",
  spaceId,
  spaces: [{ spaceId, name: spaceId, role }],
});

const identityItem = (itemId: string): ItemInfo => ({
  itemId,
  itemType: ItemType.Identity,
  version: 1,
  createdAt: 100,
  updatedAt: 100,
  hasCertificate: false,
});

describe("pickIdentityVault", () => {
  it("keeps the explicit selection while it stays in privateVaults", () => {
    const local = localVault("local-1");
    const owned = cloudVault("cloud-1", "sp-owned");
    const servers = [serverWithSpace("sp-owned", "admin")];
    expect(pickIdentityVault("local-1", [local, owned], servers, "cloud-1")).toBe("local-1");
  });

  it("clears the selection when no private vaults exist", () => {
    expect(pickIdentityVault("local-1", [], [], "team-1")).toBe("");
  });

  it("prefers an owned cloud vault over a local vault even if the local vault is active", () => {
    const local = localVault("local-1");
    const owned = cloudVault("cloud-1", "sp-owned");
    const servers = [serverWithSpace("sp-owned", "admin")];
    expect(pickIdentityVault("", [local, owned], servers, "local-1")).toBe("cloud-1");
  });

  it("prefers the active vault among multiple owned cloud vaults", () => {
    const c1 = cloudVault("cloud-1", "sp-1");
    const c2 = cloudVault("cloud-2", "sp-2");
    const servers = [serverWithSpace("sp-1", "admin"), serverWithSpace("sp-2", "admin")];
    expect(pickIdentityVault("", [c1, c2], servers, "cloud-2")).toBe("cloud-2");
  });

  it("prefers the active vault among local vaults when no owned cloud vault exists", () => {
    const l1 = localVault("local-1");
    const l2 = localVault("local-2");
    expect(pickIdentityVault("", [l1, l2], [], "local-2")).toBe("local-2");
  });

  it("falls back to the first private vault when the active vault is not private", () => {
    const l1 = localVault("local-1");
    const l2 = localVault("local-2");
    expect(pickIdentityVault("", [l1, l2], [], "shared-team")).toBe("local-1");
  });
});

describe("resolveIdentityItems", () => {
  it("reuses active-vault items when identityVault matches activeVaultId", () => {
    const active = [identityItem("id-1"), identityItem("id-2")];
    const staleFetched = { vaultId: "v1", items: [identityItem("stale")] };
    expect(resolveIdentityItems("v1", "v1", active, staleFetched)).toBe(active);
  });

  it("uses fetched items when identityVault differs from activeVaultId", () => {
    const fetched = { vaultId: "personal", items: [identityItem("id-1")] };
    expect(resolveIdentityItems("personal", "shared-team", [], fetched)).toEqual(fetched.items);
  });

  it("drops stale fetched items from a previous vault while a new vault is loading", () => {
    const fetched = { vaultId: "personal-a", items: [identityItem("id-1")] };
    expect(resolveIdentityItems("personal-b", "shared-team", [], fetched)).toEqual([]);
  });

  it("returns empty when no identity vault is selected", () => {
    expect(resolveIdentityItems("", "v1", [identityItem("id-1")], null)).toEqual([]);
  });
});

describe("refreshIdentityVault", () => {
  it("reloads the active store vault when the edited identity lives in it", async () => {
    const reloadActive = vi.fn().mockResolvedValue(undefined);
    const reloadOther = vi.fn();
    await refreshIdentityVault("v1", "v1", reloadActive, reloadOther);
    expect(reloadActive).toHaveBeenCalledTimes(1);
    expect(reloadOther).not.toHaveBeenCalled();
  });

  it("reloads the secondary vault when the edited identity lives outside the active vault", async () => {
    const reloadActive = vi.fn().mockResolvedValue(undefined);
    const reloadOther = vi.fn();
    await refreshIdentityVault("personal", "shared-team", reloadActive, reloadOther);
    expect(reloadOther).toHaveBeenCalledTimes(1);
    expect(reloadActive).not.toHaveBeenCalled();
  });

  it("is a no-op when no identity vault is selected", async () => {
    const reloadActive = vi.fn().mockResolvedValue(undefined);
    const reloadOther = vi.fn();
    await refreshIdentityVault("", "v1", reloadActive, reloadOther);
    expect(reloadActive).not.toHaveBeenCalled();
    expect(reloadOther).not.toHaveBeenCalled();
  });
});
