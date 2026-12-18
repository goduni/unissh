// Identity vault selection and item resolution for Secrets -> Identities.
// Identities live in a private vault (local, or a cloud vault in a Space you
// own), which may or may not be the sidebar's active workspace vault. Keeping
// the selection and item resolution here lets ViewSecrets drive both the
// Identities tab body and its header tab counter from the same source.

import type { ItemInfo, ServerStatus, VaultInfo } from "@/bridge/types";
import { isOwnedCloud } from "@/bridge/vaults";

export interface FetchedVaultItems {
  vaultId: string;
  items: ItemInfo[];
}

/** Pick the private vault shown in Secrets -> Identities.
 *  - Keeps `selected` when it is still one of `privateVaults`.
 *  - Otherwise prefers a cloud vault in a Space you own (company-perimeter
 *    identities) over a local one, preferring `activeVaultId` within the same tier. */
export function pickIdentityVault(
  selected: string,
  privateVaults: VaultInfo[],
  servers: ServerStatus[],
  activeVaultId: string | null,
): string {
  if (selected && privateVaults.some((v) => v.vaultId === selected)) return selected;
  if (!privateVaults.length) return "";
  const owned = privateVaults.filter((v) => isOwnedCloud(v, servers));
  if (owned.length) {
    const activeOwned = owned.find((v) => v.vaultId === activeVaultId);
    return (activeOwned ?? owned[0]).vaultId;
  }
  const activePrivate = privateVaults.find((v) => v.vaultId === activeVaultId);
  return (activePrivate ?? privateVaults[0]).vaultId;
}

/** Items for `identityVault`: reuses the store's active-vault `items` when the
 *  two match, or the separately fetched items for another private vault. */
export function resolveIdentityItems(
  identityVault: string,
  activeVaultId: string | null,
  activeItems: ItemInfo[],
  fetched: FetchedVaultItems | null,
): ItemInfo[] {
  if (!identityVault) return [];
  if (identityVault === activeVaultId) return activeItems;
  return fetched?.vaultId === identityVault ? fetched.items : [];
}

/** Refresh after creating, editing, or deleting an identity in `identityVault`.
 *  When `identityVault` is the active workspace vault, reload the store so the
 *  tab counter, Identities list, and key-usage views all update together. */
export async function refreshIdentityVault(
  identityVault: string,
  activeVaultId: string | null,
  reloadActiveVault: () => Promise<void>,
  reloadOtherVault: () => void,
): Promise<void> {
  if (!identityVault) return;
  if (identityVault === activeVaultId) {
    await reloadActiveVault();
  } else {
    reloadOtherVault();
  }
}
