//! `Storage` — opening the instance's encrypted DB and CRUD.
//!
//! **Instance isolation (spec 2A):** each instance is a separate encrypted DB
//! file with its own key. Data from different instances is never physically
//! mixed; compromising one instance's key does not expose another.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::records::{
    AccountStateRecord, AuditEntry, CachePolicy, ConsistencyIssue, ConsistencyKind,
    ConsistencyReport, ItemRecord, ItemVersion, KnownHost, MemberRole, MembershipGrant,
    MembershipManifest, PinnedMemberKey, SyncTarget, VaultRecord, VaultTrustAnchor,
};
use crate::schema::{migrate, SCHEMA_VERSION};

/// Ed25519 public-key length (sanity check on `author_pubkey` length).
const ED25519_PUBKEY_LEN: i64 = 32;
/// Minimum acceptable signature length (versioned Ed25519).
const MIN_SIG_LEN: i64 = 64;

/// DB key length (SQLCipher raw key).
pub const DB_KEY_LEN: usize = 32;

/// Storage for a single instance.
pub struct Storage {
    conn: Connection,
    automation_epoch: u64,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Storage").finish_non_exhaustive()
    }
}

/// SQLCipher sets up process-global crypto state the first time a connection
/// is keyed; two first-opens racing from different threads can observe that
/// state half-built ("sqlcipherCodecAttach: sqlcipher not initialized",
/// surfacing as a PRAGMA key error). Opens are rare (once per instance /
/// unlock), so serialize them entirely rather than special-casing the first.
static OPEN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Storage {
    /// Opens (creating if needed) the instance's encrypted DB at the given path.
    pub fn open(path: &Path, db_key: &[u8]) -> Result<Self, StorageError> {
        let _serialized = OPEN_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let conn = Connection::open(path)?;
        Self::init(conn, db_key)
    }

    /// Opens an in-memory encrypted DB (for tests / ephemeral instances).
    pub fn open_in_memory(db_key: &[u8]) -> Result<Self, StorageError> {
        let _serialized = OPEN_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let conn = Connection::open_in_memory()?;
        Self::init(conn, db_key)
    }

    fn init(conn: Connection, db_key: &[u8]) -> Result<Self, StorageError> {
        static NEXT_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        if db_key.len() != DB_KEY_LEN {
            return Err(StorageError::BadKeyLength);
        }
        // The key must be set before any DB operation. Both the hex encoding
        // and the PRAGMA itself contain the raw key — keep them in Zeroizing
        // and wipe them.
        let hex = Zeroizing::new(hex::encode(db_key));
        let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex.as_str()));
        conn.execute_batch(&pragma)?;

        // The first read operation forces decryption of the header: a wrong key
        // or a foreign/corrupt file → SQLITE_NOTADB.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(map_cipher_error)?;

        // NB: the schema does NOT declare any FOREIGN KEY (sync semantics: an
        // item may arrive before its vault), so this PRAGMA is effectively a
        // no-op right now. We keep it enabled for the future (should FKs
        // appear) — referential integrity is actually checked by
        // `check_consistency`, NOT the engine.
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;

        let storage = Self {
            conn,
            automation_epoch: NEXT_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        };
        migrate(&storage.conn)?;
        // Connection-local only: no on-disk migration or change to signed formats.
        // Triggers cover every writer, including verified sync and bulk DELETE.
        storage.conn.execute_batch("CREATE TEMP TABLE automation_revision (revision INTEGER NOT NULL); INSERT INTO automation_revision VALUES (0);")?;
        for table in [
            "vaults",
            "items",
            "known_hosts",
            "membership_manifests",
            "membership_grants",
            "pinned_member_keys",
            "vault_epoch_floor",
            "vault_trust_anchor",
            "account_state",
            "cert_meta",
        ] {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                // Recordings cannot supply credentials or targets. Check both sides
                // of UPDATE so changing a security item into a recording still revokes.
                let condition = match (table, event) {
                    ("items", "INSERT") => "WHEN NEW.item_type != 10",
                    ("items", "DELETE") => "WHEN OLD.item_type != 10",
                    ("items", "UPDATE") => "WHEN OLD.item_type != 10 OR NEW.item_type != 10",
                    _ => "",
                };
                storage.conn.execute_batch(&format!("CREATE TEMP TRIGGER automation_{table}_{event} AFTER {event} ON main.{table} {condition} BEGIN UPDATE automation_revision SET revision = revision + 1; END;"))?;
            }
        }
        Ok(storage)
    }

    /// Process-local authorization snapshot. Changes to vault/trust/identity data
    /// invalidate automation grants conservatively; reads, audit and sync cursors do not.
    /// Reopening the database always changes the epoch, including lock/unlock.
    #[expect(
        clippy::cast_sign_loss,
        reason = "revision and data_version are opaque counters only compared for equality, so reinterpreting their bits as u64 loses nothing"
    )]
    pub fn automation_revision(&self) -> Result<[u64; 2], StorageError> {
        let revision: i64 =
            self.conn
                .query_row("SELECT revision FROM automation_revision", [], |r| r.get(0))?;
        // TEMP triggers observe this connection. SQLite's data_version also
        // catches commits from another local connection/process using the same
        // instance, so those writes cannot leave an old grant valid.
        let external: i64 = self
            .conn
            .pragma_query_value(None, "data_version", |r| r.get(0))?;
        Ok([
            self.automation_epoch,
            (revision as u64).wrapping_add(external as u64),
        ])
    }

    /// Bounded candidate scan without loading any encrypted item payloads.
    /// Type metadata only selects candidates; callers must authenticate content.
    pub fn item_ids_page(
        &self,
        vault_id: &[u8],
        item_type: u32,
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let mut statement = self.conn.prepare("SELECT item_id FROM items WHERE vault_id = ?1 AND item_type = ?2 AND tombstone = 0 AND (?3 IS NULL OR item_id > ?3) ORDER BY item_id LIMIT ?4")?;
        let rows =
            statement.query_map(params![vault_id, item_type, after, limit], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    // --- meta (arbitrary open instance metadata) ---

    /// Versioned local access binding, stable across reopen and sync bookkeeping.
    /// Hash ciphertext and trust records, never recording payloads. This is not a
    /// wire/AAD encoding or a substitute for the vault's signature verification.
    #[expect(
        clippy::little_endian_bytes,
        reason = "fingerprint layout has been LE since v1 and outstanding automation grants are compared against it across reopen"
    )]
    pub fn automation_fingerprint(&self) -> Result<Vec<u8>, StorageError> {
        use rusqlite::types::ValueRef;
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(b"unissh.local-mcp-access.v1");
        for query in [
            "SELECT vault_id,sync_target,name_blob,wrapped_vk,version,tombstone,signature,author_pubkey,key_epoch,cache_policy,sync_tenant FROM vaults ORDER BY vault_id",
            "SELECT vault_id,item_id,item_type,content_blob,wrapped_item_key,version,tombstone,signature,author_pubkey,key_epoch FROM items WHERE item_type != 10 ORDER BY vault_id,item_id",
            "SELECT host,port,host_key FROM known_hosts ORDER BY host,port",
            "SELECT vault_id,key_epoch,manifest_blob,signature,author_pubkey FROM membership_manifests ORDER BY vault_id,key_epoch",
            "SELECT vault_id,member_pubkey,key_epoch,role,wrapped_vk,signature,author_pubkey,not_after FROM membership_grants ORDER BY vault_id,member_pubkey,key_epoch",
            "SELECT account_id,member_pubkey,fingerprint FROM pinned_member_keys ORDER BY account_id",
            "SELECT vault_id,key_epoch FROM vault_epoch_floor ORDER BY vault_id",
            "SELECT vault_id,genesis_owner_pubkey FROM vault_trust_anchor ORDER BY vault_id",
            "SELECT author_pubkey,version,payload,signature FROM account_state ORDER BY author_pubkey",
            "SELECT vault_id,item_id,not_before,not_after,serial FROM cert_meta ORDER BY vault_id,item_id",
        ] {
            digest.update((query.len() as u64).to_le_bytes());
            digest.update(query.as_bytes());
            let mut statement = self.conn.prepare(query)?;
            let columns = statement.column_count();
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                digest.update([0xff]);
                for index in 0..columns {
                    match row.get_ref(index)? {
                        ValueRef::Null => digest.update([0]),
                        ValueRef::Integer(n) => { digest.update([1]); digest.update(n.to_le_bytes()); }
                        ValueRef::Real(n) => { digest.update([2]); digest.update(n.to_bits().to_le_bytes()); }
                        ValueRef::Text(bytes) => {
                            digest.update([3]);
                            digest.update((bytes.len() as u64).to_le_bytes());
                            digest.update(bytes);
                        }
                        ValueRef::Blob(bytes) => {
                            digest.update([4]);
                            digest.update((bytes.len() as u64).to_le_bytes());
                            digest.update(bytes);
                        }
                    }
                }
            }
        }
        Ok(digest.finalize().to_vec())
    }

    /// Trust and membership fingerprint scoped to ONE vault (its vault row,
    /// membership manifests/grants, epoch floor, trust anchor, and pinned member
    /// keys). Used by per-target MCP consent binding so edits to unrelated vaults,
    /// notes, passwords, snippets, or other hosts' known_hosts never invalidate a
    /// target's grant.
    pub fn vault_trust_fingerprint(&self, vault_id: &[u8]) -> Result<Vec<u8>, StorageError> {
        use rusqlite::types::ValueRef;
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(b"unissh.mcp-vault-trust.v1");
        let hash_query =
            |digest: &mut Sha256, query: &str, bind_vault: bool| -> Result<(), StorageError> {
                digest.update((query.len() as u64).to_be_bytes());
                digest.update(query.as_bytes());
                let mut statement = self.conn.prepare(query)?;
                let columns = statement.column_count();
                let mut rows = if bind_vault {
                    statement.query(params![vault_id])?
                } else {
                    statement.query([])?
                };
                while let Some(row) = rows.next()? {
                    digest.update([0xff]);
                    for index in 0..columns {
                        match row.get_ref(index)? {
                            ValueRef::Null => digest.update([0]),
                            ValueRef::Integer(n) => {
                                digest.update([1]);
                                digest.update(n.to_be_bytes());
                            }
                            ValueRef::Real(n) => {
                                digest.update([2]);
                                digest.update(n.to_bits().to_be_bytes());
                            }
                            ValueRef::Text(bytes) => {
                                digest.update([3]);
                                digest.update((bytes.len() as u64).to_be_bytes());
                                digest.update(bytes);
                            }
                            ValueRef::Blob(bytes) => {
                                digest.update([4]);
                                digest.update((bytes.len() as u64).to_be_bytes());
                                digest.update(bytes);
                            }
                        }
                    }
                }
                Ok(())
            };
        for (query, bind_vault) in [
            ("SELECT vault_id,sync_target,wrapped_vk,version,tombstone,signature,author_pubkey,key_epoch,cache_policy,sync_tenant FROM vaults WHERE vault_id = ?1", true),
            ("SELECT vault_id,key_epoch,manifest_blob,signature,author_pubkey FROM membership_manifests WHERE vault_id = ?1 ORDER BY key_epoch", true),
            ("SELECT vault_id,member_pubkey,key_epoch,role,wrapped_vk,signature,author_pubkey,not_after FROM membership_grants WHERE vault_id = ?1 ORDER BY member_pubkey,key_epoch", true),
            ("SELECT vault_id,key_epoch FROM vault_epoch_floor WHERE vault_id = ?1", true),
            ("SELECT vault_id,genesis_owner_pubkey FROM vault_trust_anchor WHERE vault_id = ?1", true),
            ("SELECT account_id,member_pubkey,fingerprint FROM pinned_member_keys ORDER BY account_id", false),
        ] {
            hash_query(&mut digest, query, bind_vault)?;
        }
        Ok(digest.finalize().to_vec())
    }

    /// Writes an instance metadata value (e.g. instance_id).
    pub fn set_meta(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO meta (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, value],
        )?;
        Ok(())
    }

    /// Reads an instance metadata value.
    pub fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?)
    }

    /// Schema version of the open DB.
    pub const fn schema_version(&self) -> i64 {
        SCHEMA_VERSION
    }

    /// Runs a closure inside a single SQLite transaction (`BEGIN`/`COMMIT`, or
    /// `ROLLBACK` on error). Lets upper layers perform atomic multi-step
    /// operations (e.g. rename = put+tombstone). The closure's error must be
    /// convertible from [`StorageError`].
    ///
    /// Nests: called while a transaction is already open, it runs the closure
    /// under a `SAVEPOINT` instead — an error undoes only the closure's writes,
    /// success folds them into the outer transaction, and the OUTER transaction
    /// alone decides what is committed. So an operation that is atomic on its own
    /// (e.g. a vault tombstone) can also be one step of a larger atomic operation.
    pub fn transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce() -> Result<T, E>,
        E: From<StorageError>,
    {
        if !self.conn.is_autocommit() {
            self.conn
                .execute_batch("SAVEPOINT nested")
                .map_err(|e| E::from(StorageError::from(e)))?;
            return match f() {
                Ok(v) => {
                    self.conn
                        .execute_batch("RELEASE nested")
                        .map_err(|e| E::from(StorageError::from(e)))?;
                    Ok(v)
                }
                Err(e) => {
                    if let Err(rb) = self
                        .conn
                        .execute_batch("ROLLBACK TO nested; RELEASE nested")
                    {
                        log::warn!("storage: rolling back a nested transaction failed: {rb}");
                    }
                    Err(e)
                }
            };
        }
        self.conn
            .execute_batch("BEGIN")
            .map_err(|e| E::from(StorageError::from(e)))?;
        match f() {
            Ok(v) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| E::from(StorageError::from(e)))?;
                Ok(v)
            }
            Err(e) => {
                if let Err(rb) = self.conn.execute_batch("ROLLBACK") {
                    log::warn!("storage: rolling back a transaction failed: {rb}");
                }
                Err(e)
            }
        }
    }

    // --- vaults ---

    /// Inserts or updates a vault. The version must grow monotonically
    /// (anti-rollback in a single UPSERT via `WHERE excluded.version > vaults.version`).
    pub fn put_vault(&self, v: &VaultRecord) -> Result<(), StorageError> {
        let version = checked_version(v.version)?;
        let key_epoch = checked_version(v.key_epoch)?;
        let changed = self.conn.execute(
            "INSERT INTO vaults
               (vault_id, sync_target, name_blob, wrapped_vk, version, tombstone, signature, author_pubkey, key_epoch, cache_policy, sync_tenant)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(vault_id) DO UPDATE SET
               sync_target=excluded.sync_target, name_blob=excluded.name_blob,
               wrapped_vk=excluded.wrapped_vk, version=excluded.version,
               tombstone=excluded.tombstone, signature=excluded.signature,
               author_pubkey=excluded.author_pubkey, key_epoch=excluded.key_epoch,
               cache_policy=excluded.cache_policy,
               sync_tenant=CASE WHEN length(excluded.sync_tenant)=0 THEN vaults.sync_tenant ELSE excluded.sync_tenant END
             WHERE excluded.version > vaults.version",
            params![
                v.vault_id,
                v.sync_target.to_i64(),
                v.name_blob,
                v.wrapped_vk,
                version,
                i64::from(v.tombstone),
                v.signature,
                v.author_pubkey,
                key_epoch,
                v.cache_policy.to_i64(),
                v.sync_tenant,
            ],
        )?;
        if changed == 0 {
            // PK conflict and the WHERE rejected the update → version rollback.
            let cur = self.conn.query_row(
                "SELECT version FROM vaults WHERE vault_id = ?1",
                params![v.vault_id],
                |r| get_u64(r, 0),
            )?;
            return Err(StorageError::VersionRollback {
                current: cur,
                attempted: v.version,
            });
        }
        Ok(())
    }

    /// Returns a vault by id (including tombstoned ones).
    pub fn get_vault(&self, vault_id: &[u8]) -> Result<Option<VaultRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, sync_target, name_blob, wrapped_vk, version, tombstone, signature, author_pubkey, key_epoch, cache_policy, sync_tenant
             FROM vaults WHERE vault_id = ?1",
        )?;
        Ok(stmt
            .query_row(params![vault_id], map_vault_row)
            .optional()?)
    }

    /// List of non-deleted vaults.
    pub fn list_vaults(&self) -> Result<Vec<VaultRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, sync_target, name_blob, wrapped_vk, version, tombstone, signature, author_pubkey, key_epoch, cache_policy, sync_tenant
             FROM vaults WHERE tombstone = 0 ORDER BY vault_id",
        )?;
        let rows = stmt
            .query_map([], map_vault_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Cloud vaults deleted LOCALLY (tombstone). `list_vaults` hides them
    /// (`tombstone=0`), and pull does not resurrect them (LWW: the local
    /// tombstone is newer than the live server copy), so restoring from the
    /// server requires explicit access to them.
    pub fn list_tombstoned_cloud_vaults(&self) -> Result<Vec<VaultRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, sync_target, name_blob, wrapped_vk, version, tombstone, signature, author_pubkey, key_epoch, cache_policy, sync_tenant
             FROM vaults WHERE tombstone = 1 AND sync_target = ?1 ORDER BY vault_id",
        )?;
        let rows = stmt
            .query_map(params![SyncTarget::Cloud.to_i64()], map_vault_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// **One-time binding of legacy cloud vaults to a server** (1:1 binding):
    /// sets `sync_tenant = tenant` on EVERY cloud (`sync_target=Cloud`) vault
    /// whose `sync_tenant` is currently empty (unbound). Local vaults and
    /// already-bound cloud vaults are left untouched. Returns the number of
    /// affected rows.
    ///
    /// A direct `UPDATE` of the routing label (NOT part of the signature) — the
    /// record's version/signature do NOT change, so the existing signature stays
    /// valid. Call ONLY when exactly one server is bound (otherwise you may bind
    /// to the wrong one).
    pub fn bind_unbound_cloud_vaults(&self, tenant: &[u8]) -> Result<usize, StorageError> {
        let cloud = SyncTarget::Cloud.to_i64();
        // Dirty the about-to-be-bound vaults + their contents FIRST (while still identifiable
        // by an empty sync_tenant), so binding triggers a full push to the newly-bound server.
        let unbound = "sync_target = ?1 AND length(sync_tenant) = 0";
        let in_unbound =
            "vault_id IN (SELECT vault_id FROM vaults WHERE sync_target = ?1 AND length(sync_tenant) = 0)";
        self.conn.execute(
            &format!("UPDATE vaults SET dirty = 1 WHERE {unbound}"),
            params![cloud],
        )?;
        self.conn.execute(
            &format!("UPDATE items SET dirty = 1 WHERE {in_unbound}"),
            params![cloud],
        )?;
        self.conn.execute(
            &format!("UPDATE membership_manifests SET dirty = 1 WHERE {in_unbound}"),
            params![cloud],
        )?;
        self.conn.execute(
            &format!("UPDATE membership_grants SET dirty = 1 WHERE {in_unbound}"),
            params![cloud],
        )?;
        let n = self.conn.execute(
            "UPDATE vaults SET sync_tenant = ?1
             WHERE sync_target = ?2 AND length(sync_tenant) = 0",
            params![tenant, cloud],
        )?;
        Ok(n)
    }

    /// Bind EXACTLY ONE cloud vault to `tenant` (1:1). Unlike
    /// [`Self::bind_unbound_cloud_vaults`], this touches only the given
    /// `vault_id` — used when creating a new cloud vault, so as not to affect
    /// other legacy vaults. A direct `UPDATE` of the routing label (NOT part of
    /// the signature) — the version/signature do not change.
    pub fn set_vault_tenant(&self, vault_id: &[u8], tenant: &[u8]) -> Result<(), StorageError> {
        let n = self.conn.execute(
            "UPDATE vaults SET sync_tenant = ?1 WHERE vault_id = ?2 AND sync_target = ?3",
            params![tenant, vault_id, SyncTarget::Cloud.to_i64()],
        )?;
        // Binding is a routing-label change that dirties nothing — so re-mark the vault and
        // its contents dirty, or a previously-synced vault never re-pushes to the new server.
        if n > 0 {
            self.mark_vault_and_contents_dirty(vault_id)?;
        }
        Ok(())
    }

    /// Record that a vault BELONGS to `tenant` — for a vault that came FROM it.
    ///
    /// Same routing-label `UPDATE` as [`Self::set_vault_tenant`] and, like it, no
    /// version or signature changes. It differs in one way, and that is the whole
    /// point: it does NOT dirty the vault. `set_vault_tenant` binds a vault to a
    /// server it has never been on, so a full push has to follow. A vault that was
    /// just pulled is already on that server, byte for byte — dirtying it would push
    /// a copy back at the version it just arrived at, which is exactly the pointless
    /// round trip the born-bound work exists to prevent.
    ///
    /// Only for a binding the caller can PROVE from the sync itself (the record
    /// arrived in that tenant's delta and passed authority). Never infer a binding.
    pub fn adopt_pulled_binding(&self, vault_id: &[u8], tenant: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE vaults SET sync_tenant = ?1
             WHERE vault_id = ?2 AND sync_target = ?3 AND length(sync_tenant) = 0",
            params![tenant, vault_id, SyncTarget::Cloud.to_i64()],
        )?;
        Ok(())
    }

    /// Unbind all cloud vaults bound to `tenant` (e.g. when a server is
    /// removed): they become unbound and can be bound again. A direct `UPDATE`
    /// of the routing label — the version/signature do not change. Returns the
    /// number of affected rows.
    pub fn clear_binding_for_tenant(&self, tenant: &[u8]) -> Result<usize, StorageError> {
        let n = self.conn.execute(
            "UPDATE vaults SET sync_tenant = X''
             WHERE sync_target = ?1 AND sync_tenant = ?2",
            params![SyncTarget::Cloud.to_i64(), tenant],
        )?;
        Ok(n)
    }

    /// Unbind EXACTLY ONE cloud vault from its server (the per-vault inverse of
    /// [`Self::set_vault_tenant`]): clears its routing label so it stops syncing.
    /// The vault and its data stay on this device; any server-side copy is left
    /// as-is (orphaned). A direct `UPDATE` of the label — the version/signature
    /// do not change. Nothing is re-dirtied: an unbound vault matches no server's
    /// tenant, so there is nothing to push. Returns the rows affected (0 or 1).
    pub fn unbind_vault(&self, vault_id: &[u8]) -> Result<usize, StorageError> {
        // `length(sync_tenant) > 0` scopes the UPDATE to a *bound* vault, so a
        // repeat on an already-unbound (or never-bound) vault matches nothing and
        // returns 0 — SQLite otherwise counts an X''→X'' no-op write as a change.
        let n = self.conn.execute(
            "UPDATE vaults SET sync_tenant = X''
             WHERE vault_id = ?1 AND sync_target = ?2 AND length(sync_tenant) > 0",
            params![vault_id, SyncTarget::Cloud.to_i64()],
        )?;
        Ok(n)
    }

    // --- items ---

    /// Inserts or updates an item. The version must grow monotonically. A
    /// deletion is a record with `tombstone = true` and an incremented version.
    pub fn put_item(&self, it: &ItemRecord) -> Result<(), StorageError> {
        let version = checked_version(it.version)?;
        // Timestamps are stamped here, not taken from the record: created_at is
        // set only on insert (preserved on conflict), updated_at is always
        // refreshed. The one way to give an item other times is
        // `set_item_timestamps`, for a copy that must keep its source's.
        let now = now_secs();
        let key_epoch = checked_version(it.key_epoch)?;
        let changed = self.conn.execute(
            "INSERT INTO items
               (vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11)
             ON CONFLICT(vault_id, item_id) DO UPDATE SET
               item_type=excluded.item_type, content_blob=excluded.content_blob,
               wrapped_item_key=excluded.wrapped_item_key, version=excluded.version,
               tombstone=excluded.tombstone, signature=excluded.signature,
               author_pubkey=excluded.author_pubkey, updated_at=excluded.updated_at,
               key_epoch=excluded.key_epoch
             WHERE excluded.version > items.version",
            params![
                it.vault_id,
                it.item_id,
                i64::from(it.item_type),
                it.content_blob,
                it.wrapped_item_key,
                version,
                i64::from(it.tombstone),
                it.signature,
                it.author_pubkey,
                now,
                key_epoch,
            ],
        )?;
        if changed == 0 {
            let cur = self.conn.query_row(
                "SELECT version FROM items WHERE vault_id = ?1 AND item_id = ?2",
                params![it.vault_id, it.item_id],
                |r| get_u64(r, 0),
            )?;
            return Err(StorageError::VersionRollback {
                current: cur,
                attempted: it.version,
            });
        }
        Ok(())
    }

    /// Overwrites an item's storage-owned timestamps. They are local metadata
    /// (not signed, not synced) that [`Self::put_item`] stamps with the current
    /// time; a copy of an item into another vault uses this to keep the
    /// original's, so the item does not look newly created. Returns whether the
    /// item exists.
    pub fn set_item_timestamps(
        &self,
        vault_id: &[u8],
        item_id: &[u8],
        created_at: i64,
        updated_at: i64,
    ) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE items SET created_at = ?3, updated_at = ?4 WHERE vault_id = ?1 AND item_id = ?2",
            params![vault_id, item_id, created_at, updated_at],
        )?;
        Ok(n > 0)
    }

    /// Returns an item by (vault_id, item_id), including tombstoned ones.
    pub fn get_item(
        &self,
        vault_id: &[u8],
        item_id: &[u8],
    ) -> Result<Option<ItemRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch
             FROM items WHERE vault_id = ?1 AND item_id = ?2",
        )?;
        Ok(stmt
            .query_row(params![vault_id, item_id], map_item_row)
            .optional()?)
    }

    /// List of non-deleted items in a vault.
    pub fn list_items(&self, vault_id: &[u8]) -> Result<Vec<ItemRecord>, StorageError> {
        self.query_items(vault_id, false)
    }

    /// List of a vault's items, including tombstones (for sync).
    pub fn list_items_including_tombstones(
        &self,
        vault_id: &[u8],
    ) -> Result<Vec<ItemRecord>, StorageError> {
        self.query_items(vault_id, true)
    }

    fn query_items(
        &self,
        vault_id: &[u8],
        include_tombstones: bool,
    ) -> Result<Vec<ItemRecord>, StorageError> {
        let sql = if include_tombstones {
            "SELECT vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch
             FROM items WHERE vault_id = ?1 ORDER BY item_id"
        } else {
            "SELECT vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch
             FROM items WHERE vault_id = ?1 AND tombstone = 0 ORDER BY item_id"
        };
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt
            .query_map(params![vault_id], map_item_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- item version history (archive of past secret versions) ---

    /// Stores `record` and clears its version history **in a single
    /// transaction** — an atomic secret tombstone: a crash cannot leave a
    /// tombstone with live history (otherwise the deleted plaintext
    /// "resurrects" via `get_item_version`).
    pub fn put_item_and_clear_history(&self, record: &ItemRecord) -> Result<(), StorageError> {
        self.transaction(|| {
            self.put_item(record)?;
            self.clear_item_history(&record.vault_id, &record.item_id)?;
            Ok::<(), StorageError>(())
        })
    }

    /// Stores `record`, first archiving the current (live) version of the item
    /// into `item_history` — all in a single transaction. After writing, it
    /// trims history down to the `retain` newest versions. For secrets with
    /// history (password/note).
    pub fn archive_and_put(&self, record: &ItemRecord, retain: usize) -> Result<(), StorageError> {
        self.transaction(|| {
            if let Some(existing) = self.get_item(&record.vault_id, &record.item_id)? {
                if !existing.tombstone {
                    self.insert_history(&existing)?;
                }
            }
            self.put_item(record)?;
            self.trim_history(&record.vault_id, &record.item_id, retain)?;
            Ok::<(), StorageError>(())
        })
    }

    fn insert_history(&self, r: &ItemRecord) -> Result<(), StorageError> {
        // OR IGNORE: UNIQUE(vault_id,item_id,version) makes archiving idempotent.
        self.conn.execute(
            "INSERT OR IGNORE INTO item_history
             (vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                r.vault_id, r.item_id, i64::from(r.item_type), r.content_blob, r.wrapped_item_key,
                checked_version(r.version)?, i64::from(r.tombstone), r.signature, r.author_pubkey,
                r.created_at, r.updated_at, checked_version(r.key_epoch)?
            ],
        )?;
        Ok(())
    }

    fn trim_history(
        &self,
        vault_id: &[u8],
        item_id: &[u8],
        retain: usize,
    ) -> Result<(), StorageError> {
        // Clamp to i64: otherwise a huge `retain` would yield a negative LIMIT,
        // which SQLite treats as "no limit" (history would not be trimmed).
        let retain = i64::try_from(retain).unwrap_or(i64::MAX);
        self.conn.execute(
            "DELETE FROM item_history WHERE vault_id=?1 AND item_id=?2 AND hseq NOT IN
             (SELECT hseq FROM item_history WHERE vault_id=?1 AND item_id=?2 ORDER BY hseq DESC LIMIT ?3)",
            params![vault_id, item_id, retain],
        )?;
        Ok(())
    }

    /// Archived versions of an item (newest first). The current version is not stored here.
    pub fn list_item_history(
        &self,
        vault_id: &[u8],
        item_id: &[u8],
    ) -> Result<Vec<ItemRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch
             FROM item_history WHERE vault_id = ?1 AND item_id = ?2 ORDER BY version DESC",
        )?;
        let rows = stmt
            .query_map(params![vault_id, item_id], map_item_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// All archived history records of a vault (for integrity auditing). Newest first.
    pub fn list_all_history(&self, vault_id: &[u8]) -> Result<Vec<ItemRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, item_id, item_type, content_blob, wrapped_item_key, version, tombstone, signature, author_pubkey, created_at, updated_at, key_epoch
             FROM item_history WHERE vault_id = ?1 ORDER BY item_id, version DESC",
        )?;
        let rows = stmt
            .query_map(params![vault_id], map_item_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Clears an item's version history (e.g. on deletion — so that the old
    /// plaintext does not "resurrect" after a tombstone).
    pub fn clear_item_history(&self, vault_id: &[u8], item_id: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM item_history WHERE vault_id = ?1 AND item_id = ?2",
            params![vault_id, item_id],
        )?;
        Ok(())
    }

    /// **Hard-delete** of all data for a single vault (cooperative `purge` on a
    /// revoke signal, server-spec §6.4): removes the vault record, ALL items
    /// (including tombstones), ALL version history, ALL membership manifests and
    /// grants, and the vault epoch floor — in a single transaction (atomically).
    /// Unlike a tombstone (`put_vault`/`put_item` with `tombstone=true`), rows
    /// here are physically deleted: no ciphertext or vault metadata remains on
    /// the device.
    ///
    /// **Best-effort/hygiene, NOT a remote-wipe** (server-spec §6.4): data
    /// already synced to OTHER or modified clients is not revoked by this —
    /// enforcement is cooperative. The decision of "when to purge" is made by
    /// the `vault` layer (`Vault::purge_vault`) on a verified signal; storage
    /// only deletes.
    pub fn purge_vault_data(&self, vault_id: &[u8]) -> Result<(), StorageError> {
        self.purge(vault_id, true)
    }

    /// [`Self::purge_vault_data`] that KEEPS the vault's trust anchor (the
    /// pinned genesis owner). For dropping a local copy so that the server's
    /// copy is pulled anew ("Restore deleted"): the vault comes back, and a
    /// teammate's vault must come back under the owner the user confirmed,
    /// not wait for a fresh confirmation — or be offered a different owner.
    /// A verified revoke uses [`Self::purge_vault_data`], which drops it.
    pub fn purge_vault_data_keeping_trust(&self, vault_id: &[u8]) -> Result<(), StorageError> {
        self.purge(vault_id, false)
    }

    fn purge(&self, vault_id: &[u8], drop_trust_anchor: bool) -> Result<(), StorageError> {
        self.transaction(|| {
            self.conn.execute(
                "DELETE FROM item_history WHERE vault_id = ?1",
                params![vault_id],
            )?;
            self.conn
                .execute("DELETE FROM items WHERE vault_id = ?1", params![vault_id])?;
            self.conn.execute(
                "DELETE FROM membership_grants WHERE vault_id = ?1",
                params![vault_id],
            )?;
            self.conn.execute(
                "DELETE FROM membership_manifests WHERE vault_id = ?1",
                params![vault_id],
            )?;
            self.conn.execute(
                "DELETE FROM vault_epoch_floor WHERE vault_id = ?1",
                params![vault_id],
            )?;
            if drop_trust_anchor {
                self.conn.execute(
                    "DELETE FROM vault_trust_anchor WHERE vault_id = ?1",
                    params![vault_id],
                )?;
            }
            self.conn
                .execute("DELETE FROM vaults WHERE vault_id = ?1", params![vault_id])?;
            self.conn.execute(
                "DELETE FROM cert_meta WHERE vault_id = ?1",
                params![vault_id],
            )?;
            Ok::<(), StorageError>(())
        })
    }

    // --- known hosts (SSH TOFU/pinning, spec 10.4) ---

    /// Returns the pinned host key for (host, port), if any.
    pub fn get_known_host(&self, host: &str, port: u16) -> Result<Option<Vec<u8>>, StorageError> {
        // Canonicalization: hostnames are case-insensitive (DNS). Without it
        // `Host`/`host`/alias variants get pinned into DIFFERENT rows and each
        // silently re-TOFUs — narrowing the MITM-protection window. Lowercasing
        // does not change IP literals.
        let host = host.to_ascii_lowercase();
        Ok(self
            .conn
            .query_row(
                "SELECT host_key FROM known_hosts WHERE host = ?1 AND port = ?2",
                params![host, i64::from(port)],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?)
    }

    /// Pins a host key (TOFU). Overwrites an existing one — a key change
    /// (re-pinning) is controlled by the calling layer.
    pub fn put_known_host(
        &self,
        host: &str,
        port: u16,
        host_key: &[u8],
    ) -> Result<(), StorageError> {
        let host = host.to_ascii_lowercase(); // canonical (see get_known_host)
        let added_at = now_secs();
        self.conn.execute(
            "INSERT INTO known_hosts (host, port, host_key, added_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(host, port) DO UPDATE SET host_key=excluded.host_key, added_at=excluded.added_at",
            params![host, i64::from(port), host_key, added_at],
        )?;
        Ok(())
    }

    /// List of all pinned host keys.
    pub fn list_known_hosts(&self) -> Result<Vec<KnownHost>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT host, port, host_key, added_at FROM known_hosts ORDER BY host, port",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(KnownHost {
                    host: r.get(0)?,
                    port: r.get::<_, u16>(1)?,
                    host_key: r.get(2)?,
                    added_at: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Removes a pinned host key ("forget host"). Returns whether a row existed.
    pub fn remove_known_host(&self, host: &str, port: u16) -> Result<bool, StorageError> {
        let host = host.to_ascii_lowercase(); // canonical (see get_known_host)
        let n = self.conn.execute(
            "DELETE FROM known_hosts WHERE host = ?1 AND port = ?2",
            params![host, i64::from(port)],
        )?;
        Ok(n > 0)
    }

    // --- membership: manifests + grants (storage for sharing, spec §13) ---
    //
    // Storage keeps the signed blobs/wrappers as-is and does **not** verify
    // signatures/epochs/issuance authority — that is the `vault` layer (P3).

    /// Inserts or updates a membership manifest (UPSERT on `(vault_id, key_epoch)`).
    pub fn put_membership_manifest(&self, m: &MembershipManifest) -> Result<(), StorageError> {
        let key_epoch = checked_version(m.key_epoch)?;
        self.conn.execute(
            "INSERT INTO membership_manifests
               (vault_id, key_epoch, manifest_blob, signature, author_pubkey)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(vault_id, key_epoch) DO UPDATE SET
               manifest_blob=excluded.manifest_blob, signature=excluded.signature,
               author_pubkey=excluded.author_pubkey",
            params![
                m.vault_id,
                key_epoch,
                m.manifest_blob,
                m.signature,
                m.author_pubkey
            ],
        )?;
        Ok(())
    }

    /// Returns a vault's membership manifest for the given epoch, if any.
    pub fn get_membership_manifest(
        &self,
        vault_id: &[u8],
        key_epoch: u64,
    ) -> Result<Option<MembershipManifest>, StorageError> {
        let epoch = checked_version(key_epoch)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, key_epoch, manifest_blob, signature, author_pubkey
             FROM membership_manifests WHERE vault_id = ?1 AND key_epoch = ?2",
        )?;
        Ok(stmt
            .query_row(params![vault_id, epoch], map_manifest_row)
            .optional()?)
    }

    /// The highest epoch for which the vault has a membership manifest (`None`
    /// if there are no manifests — a single-owner local vault). Read-only; used
    /// by the `vault` layer to determine the current membership epoch before a
    /// VK rotation (a freshly created vault's record carries `key_epoch=0`,
    /// while the genesis manifest lives at epoch 1 — a mismatch until the first
    /// rotation).
    pub fn latest_membership_epoch(&self, vault_id: &[u8]) -> Result<Option<u64>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT MAX(key_epoch) FROM membership_manifests WHERE vault_id = ?1",
        )?;
        let epoch: Option<i64> = stmt.query_row(params![vault_id], |r| r.get(0))?;
        Ok(epoch.map(|e| stored_u64(0, e)).transpose()?)
    }

    /// Inserts or updates an access grant (UPSERT on
    /// `(vault_id, member_pubkey, key_epoch)`).
    pub fn put_membership_grant(&self, g: &MembershipGrant) -> Result<(), StorageError> {
        let key_epoch = checked_version(g.key_epoch)?;
        self.conn.execute(
            "INSERT INTO membership_grants
               (vault_id, member_pubkey, key_epoch, role, not_after, wrapped_vk, signature, author_pubkey)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(vault_id, member_pubkey, key_epoch) DO UPDATE SET
               role=excluded.role, not_after=excluded.not_after, wrapped_vk=excluded.wrapped_vk,
               signature=excluded.signature, author_pubkey=excluded.author_pubkey",
            params![
                g.vault_id,
                g.member_pubkey,
                key_epoch,
                g.role.to_i64(),
                g.not_after,
                g.wrapped_vk,
                g.signature,
                g.author_pubkey,
            ],
        )?;
        Ok(())
    }

    /// List of a vault's grants for a specific key epoch.
    pub fn list_membership_grants(
        &self,
        vault_id: &[u8],
        key_epoch: u64,
    ) -> Result<Vec<MembershipGrant>, StorageError> {
        let epoch = checked_version(key_epoch)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, member_pubkey, key_epoch, role, not_after, wrapped_vk, signature, author_pubkey
             FROM membership_grants WHERE vault_id = ?1 AND key_epoch = ?2 ORDER BY member_pubkey",
        )?;
        let rows = stmt
            .query_map(params![vault_id, epoch], map_grant_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // ── sync dirty-tracking ─────────────────────────────────────────
    // The `vault` layer sets `dirty=1` on a LOCAL edit; `sync_push` sends only
    // the dirty objects of bound cloud vaults and clears the flag after a
    // successful push. Data arriving from the server goes through the
    // low-level `put_*` (not through `vault`) → stays `dirty=0` and is not
    // sent back.

    /// Marks a vault record as edited locally (needs to be pushed).
    pub fn mark_vault_dirty(&self, vault_id: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE vaults SET dirty = 1 WHERE vault_id = ?1",
            params![vault_id],
        )?;
        Ok(())
    }

    /// Marks an item as edited locally (needs to be pushed).
    pub fn mark_item_dirty(&self, vault_id: &[u8], item_id: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE items SET dirty = 1 WHERE vault_id = ?1 AND item_id = ?2",
            params![vault_id, item_id],
        )?;
        Ok(())
    }

    /// Mark a vault record AND all of its items / manifests / grants dirty, so the next
    /// `sync_push` re-uploads the ENTIRE vault. Used when (re-)binding an existing vault to
    /// a server: the routing-label change (`sync_tenant`) alone touches no `dirty` flag, so
    /// without this a previously-synced vault never re-pushes its record to the newly-bound
    /// server — the classic "I bound my vault but it never uploaded" bug.
    pub fn mark_vault_and_contents_dirty(&self, vault_id: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE vaults SET dirty = 1 WHERE vault_id = ?1",
            params![vault_id],
        )?;
        self.conn.execute(
            "UPDATE items SET dirty = 1 WHERE vault_id = ?1",
            params![vault_id],
        )?;
        self.conn.execute(
            "UPDATE membership_manifests SET dirty = 1 WHERE vault_id = ?1",
            params![vault_id],
        )?;
        self.conn.execute(
            "UPDATE membership_grants SET dirty = 1 WHERE vault_id = ?1",
            params![vault_id],
        )?;
        Ok(())
    }

    /// Marks the manifest AND grants of a vault at the given epoch as dirty (a membership edit).
    pub fn mark_membership_dirty(
        &self,
        vault_id: &[u8],
        key_epoch: u64,
    ) -> Result<(), StorageError> {
        let e = checked_version(key_epoch)?;
        self.conn.execute(
            "UPDATE membership_manifests SET dirty = 1 WHERE vault_id = ?1 AND key_epoch = ?2",
            params![vault_id, e],
        )?;
        self.conn.execute(
            "UPDATE membership_grants SET dirty = 1 WHERE vault_id = ?1 AND key_epoch = ?2",
            params![vault_id, e],
        )?;
        Ok(())
    }

    /// Dirty CLOUD vault records bound to `tenant` (for sync_push). Local vaults
    /// carry an empty `sync_tenant`, so the target filter keeps an empty tenant
    /// from selecting them.
    pub fn list_dirty_bound_vaults(&self, tenant: &[u8]) -> Result<Vec<VaultRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, sync_target, name_blob, wrapped_vk, version, tombstone, signature, author_pubkey, key_epoch, cache_policy, sync_tenant
             FROM vaults WHERE dirty = 1 AND sync_tenant = ?1 AND sync_target = ?2 ORDER BY vault_id",
        )?;
        let rows = stmt
            .query_map(params![tenant, SyncTarget::Cloud.to_i64()], map_vault_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The dirty items of vaults bound to `tenant`, by id, version and
    /// authorship only (in `vault_id`, `item_id` order). The content is not
    /// read: a push skips the items it will not send without loading them, and
    /// fetches the rest one by one with [`Self::get_item`].
    pub fn list_dirty_bound_item_versions(
        &self,
        tenant: &[u8],
    ) -> Result<Vec<ItemVersion>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT i.vault_id, i.item_id, i.version, i.item_type, i.author_pubkey, i.key_epoch
             FROM items i JOIN vaults v ON i.vault_id = v.vault_id
             WHERE v.sync_tenant = ?1 AND v.sync_target = ?2 AND i.dirty = 1 ORDER BY i.vault_id, i.item_id",
        )?;
        let rows = stmt
            .query_map(params![tenant, SyncTarget::Cloud.to_i64()], |row| {
                Ok(ItemVersion {
                    vault_id: row.get(0)?,
                    item_id: row.get(1)?,
                    version: get_u64(row, 2)?,
                    item_type: row.get::<_, u32>(3)?,
                    author_pubkey: row.get(4)?,
                    key_epoch: get_u64(row, 5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Dirty membership manifests of vaults bound to `tenant`.
    pub fn list_dirty_bound_manifests(
        &self,
        tenant: &[u8],
    ) -> Result<Vec<MembershipManifest>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT m.vault_id, m.key_epoch, m.manifest_blob, m.signature, m.author_pubkey
             FROM membership_manifests m JOIN vaults v ON m.vault_id = v.vault_id
             WHERE v.sync_tenant = ?1 AND v.sync_target = ?2 AND m.dirty = 1 ORDER BY m.vault_id, m.key_epoch",
        )?;
        let rows = stmt
            .query_map(
                params![tenant, SyncTarget::Cloud.to_i64()],
                map_manifest_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Dirty membership grants of vaults bound to `tenant`.
    pub fn list_dirty_bound_grants(
        &self,
        tenant: &[u8],
    ) -> Result<Vec<MembershipGrant>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT g.vault_id, g.member_pubkey, g.key_epoch, g.role, g.not_after, g.wrapped_vk, g.signature, g.author_pubkey
             FROM membership_grants g JOIN vaults v ON g.vault_id = v.vault_id
             WHERE v.sync_tenant = ?1 AND v.sync_target = ?2 AND g.dirty = 1 ORDER BY g.vault_id, g.member_pubkey, g.key_epoch",
        )?;
        let rows = stmt
            .query_map(params![tenant, SyncTarget::Cloud.to_i64()], map_grant_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Clears the dirty flag of ONE vault record — after the transport accepted it.
    /// `sync_push` clears batch by batch, so what a partly-failed push did deliver
    /// is not sent again.
    pub fn clear_vault_dirty(&self, vault_id: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE vaults SET dirty = 0 WHERE vault_id = ?1",
            params![vault_id],
        )?;
        Ok(())
    }

    /// **Drops a local edit that never reached the server**, so that the
    /// server's copy of the item can be pulled again: deletes the item row.
    /// The one item delete that ignores the version's monotonicity —
    /// [`Self::put_item`] refuses a lower version, so a local edit the server
    /// will never take would otherwise outrank the server's copy forever.
    ///
    /// Scoped to exactly that edit: the row goes only while it is still dirty
    /// (not pushed), still at `version` and still authored by `author_pubkey`.
    /// A row that was pushed, edited again or replaced by a pull since the
    /// caller looked is left alone. Which edits may be dropped (the caller's
    /// own, ones no push can deliver) is the caller's decision. The item's
    /// archived versions are left to the caller (see
    /// [`Self::delete_item_history_above`]). Returns whether the row was
    /// deleted.
    pub fn discard_unpushed_item(
        &self,
        vault_id: &[u8],
        item_id: &[u8],
        version: u64,
        author_pubkey: &[u8],
    ) -> Result<bool, StorageError> {
        let version = checked_version(version)?;
        let n = self.conn.execute(
            "DELETE FROM items
             WHERE vault_id = ?1 AND item_id = ?2 AND dirty = 1 AND version = ?3
               AND author_pubkey = ?4",
            params![vault_id, item_id, version, author_pubkey],
        )?;
        Ok(n > 0)
    }

    /// Deletes the archived versions of an item above `version`: after a
    /// dropped local edit (see [`Self::discard_unpushed_item`]) the versions
    /// newer than the server's copy are the discarded edits', and an archive
    /// above the item's current version would keep them under the numbers its
    /// next real versions take (archiving is `INSERT OR IGNORE` per version).
    pub fn delete_item_history_above(
        &self,
        vault_id: &[u8],
        item_id: &[u8],
        version: u64,
    ) -> Result<(), StorageError> {
        let version = checked_version(version)?;
        self.conn.execute(
            "DELETE FROM item_history WHERE vault_id = ?1 AND item_id = ?2 AND version > ?3",
            params![vault_id, item_id, version],
        )?;
        Ok(())
    }

    /// Clears the dirty flag of ONE item (see [`Self::clear_vault_dirty`]).
    pub fn clear_item_dirty(&self, vault_id: &[u8], item_id: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE items SET dirty = 0 WHERE vault_id = ?1 AND item_id = ?2",
            params![vault_id, item_id],
        )?;
        Ok(())
    }

    /// Clears the dirty flag of ONE membership manifest (see [`Self::clear_vault_dirty`]).
    pub fn clear_manifest_dirty(
        &self,
        vault_id: &[u8],
        key_epoch: u64,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE membership_manifests SET dirty = 0 WHERE vault_id = ?1 AND key_epoch = ?2",
            params![vault_id, checked_version(key_epoch)?],
        )?;
        Ok(())
    }

    /// Clears the dirty flag of ONE membership grant (see [`Self::clear_vault_dirty`]).
    pub fn clear_grant_dirty(
        &self,
        vault_id: &[u8],
        member_pubkey: &[u8],
        key_epoch: u64,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE membership_grants SET dirty = 0
             WHERE vault_id = ?1 AND member_pubkey = ?2 AND key_epoch = ?3",
            params![vault_id, member_pubkey, checked_version(key_epoch)?],
        )?;
        Ok(())
    }

    /// Removes a grant (revokes a member's access for an epoch). Returns whether a row existed.
    pub fn remove_membership_grant(
        &self,
        vault_id: &[u8],
        member_pubkey: &[u8],
        key_epoch: u64,
    ) -> Result<bool, StorageError> {
        let epoch = checked_version(key_epoch)?;
        let n = self.conn.execute(
            "DELETE FROM membership_grants
             WHERE vault_id = ?1 AND member_pubkey = ?2 AND key_epoch = ?3",
            params![vault_id, member_pubkey, epoch],
        )?;
        Ok(n > 0)
    }

    // --- member-pubkey pinning (anti-spoof, spec §13 item 12) ---

    /// Pins a member's public key to an account (UPSERT on `account_id`;
    /// `added_at` is set by storage). An overwrite is a re-pin; the decision to
    /// change the key is made by the layer above.
    pub fn pin_member_key(
        &self,
        account_id: &[u8],
        member_pubkey: &[u8],
        fingerprint: &str,
    ) -> Result<(), StorageError> {
        let added_at = now_secs();
        self.conn.execute(
            "INSERT INTO pinned_member_keys (account_id, member_pubkey, fingerprint, added_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET
               member_pubkey=excluded.member_pubkey, fingerprint=excluded.fingerprint,
               added_at=excluded.added_at",
            params![account_id, member_pubkey, fingerprint, added_at],
        )?;
        Ok(())
    }

    /// Returns the pinned member key by `account_id`, if any.
    pub fn get_pinned_member_key(
        &self,
        account_id: &[u8],
    ) -> Result<Option<PinnedMemberKey>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT account_id, member_pubkey, fingerprint, added_at
             FROM pinned_member_keys WHERE account_id = ?1",
        )?;
        Ok(stmt
            .query_row(params![account_id], map_pinned_row)
            .optional()?)
    }

    /// List of all pinned member keys.
    pub fn list_pinned_member_keys(&self) -> Result<Vec<PinnedMemberKey>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT account_id, member_pubkey, fingerprint, added_at
             FROM pinned_member_keys ORDER BY account_id",
        )?;
        let rows = stmt
            .query_map([], map_pinned_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Removes a pinned member key. Returns whether a row existed.
    pub fn remove_pinned_member_key(&self, account_id: &[u8]) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "DELETE FROM pinned_member_keys WHERE account_id = ?1",
            params![account_id],
        )?;
        Ok(n > 0)
    }

    // --- append-only audit log (storage of signed events, spec §13) ---
    //
    // Append-only: insert at the end only, no update/delete. Storage does not
    // sign — `entry_blob` arrives already signed (the layer above).

    /// Appends a record to the audit log. Returns the assigned `seq` (monotonic).
    /// `recorded_at` is set by storage.
    pub fn append_audit(
        &self,
        entry_blob: &[u8],
        signature: &[u8],
        author_pubkey: &[u8],
    ) -> Result<u64, StorageError> {
        let recorded_at = now_secs();
        self.conn.execute(
            "INSERT INTO audit_log (entry_blob, signature, author_pubkey, recorded_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![entry_blob, signature, author_pubkey, recorded_at],
        )?;
        Ok(stored_u64(0, self.conn.last_insert_rowid())?)
    }

    /// Audit records with `seq > since_seq`, in ascending `seq` order. A
    /// cursor-based drain for sync/verification by the layer above.
    pub fn list_audit(&self, since_seq: u64) -> Result<Vec<AuditEntry>, StorageError> {
        // seq is an autoincrement rowid (i64). A since_seq beyond i64 → empty
        // (no seq can be larger), without overflow when binding.
        let Ok(since) = i64::try_from(since_seq) else {
            return Ok(Vec::new());
        };
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, entry_blob, signature, author_pubkey, recorded_at
             FROM audit_log WHERE seq > ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt
            .query_map(params![since], map_audit_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- sync-state: sync cursor and vault epoch floor (spec §13 item 2) ---
    //
    // Storage only (read/write). Floor monotonicity (no lowering) and cursor
    // anti-rollback are enforced by the `vault`/`sync` layer (P4/P6) — this is
    // raw storage.

    /// Writes a sync cursor by key (UPSERT). `v` is stored as INTEGER (i64).
    pub fn set_sync_cursor(&self, key: &str, v: u64) -> Result<(), StorageError> {
        let value = checked_version(v)?;
        self.conn.execute(
            "INSERT INTO sync_state (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, value],
        )?;
        Ok(())
    }

    /// Reads a sync cursor by key.
    pub fn get_sync_cursor(&self, key: &str) -> Result<Option<u64>, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT v FROM sync_state WHERE k = ?1", params![key], |r| {
                get_u64(r, 0)
            })
            .optional()?)
    }

    /// Writes the vault epoch floor (the minimum acceptable epoch, anti-rollback)
    /// (UPSERT on `vault_id`).
    pub fn set_vault_epoch_floor(&self, vault_id: &[u8], epoch: u64) -> Result<(), StorageError> {
        let value = checked_version(epoch)?;
        self.conn.execute(
            "INSERT INTO vault_epoch_floor (vault_id, key_epoch) VALUES (?1, ?2)
             ON CONFLICT(vault_id) DO UPDATE SET key_epoch = excluded.key_epoch",
            params![vault_id, value],
        )?;
        Ok(())
    }

    /// Reads the vault epoch floor.
    pub fn get_vault_epoch_floor(&self, vault_id: &[u8]) -> Result<Option<u64>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT key_epoch FROM vault_epoch_floor WHERE vault_id = ?1",
                params![vault_id],
                |r| get_u64(r, 0),
            )
            .optional()?)
    }

    // --- per-vault trust anchor (genesis-owner, A0) ---

    /// Writes the per-vault anchor (UPSERT on `vault_id`; `pinned_at` is set by storage).
    /// Storage only: the TOFU control (no silent re-binding) is enforced by the
    /// `vault` layer (`pin_and_verify_vault_anchor`), as with `pin_member_key`.
    pub fn set_vault_trust_anchor(
        &self,
        vault_id: &[u8],
        genesis_owner_pubkey: &[u8],
    ) -> Result<(), StorageError> {
        let pinned_at = now_secs();
        self.conn.execute(
            "INSERT INTO vault_trust_anchor (vault_id, genesis_owner_pubkey, pinned_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(vault_id) DO UPDATE SET
               genesis_owner_pubkey=excluded.genesis_owner_pubkey, pinned_at=excluded.pinned_at",
            params![vault_id, genesis_owner_pubkey, pinned_at],
        )?;
        Ok(())
    }

    /// Returns the per-vault anchor by `vault_id`, if pinned.
    pub fn get_vault_trust_anchor(
        &self,
        vault_id: &[u8],
    ) -> Result<Option<VaultTrustAnchor>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT vault_id, genesis_owner_pubkey, pinned_at
             FROM vault_trust_anchor WHERE vault_id = ?1",
        )?;
        Ok(stmt
            .query_row(params![vault_id], map_vault_trust_anchor_row)
            .optional()?)
    }

    // --- per-account state (A3) ---

    /// Writes per-account state (UPSERT on `author_pubkey`; `updated_at` is set
    /// by storage). Storage only: LWW by `version` is enforced by the sync/ffi layer.
    pub fn set_account_state(
        &self,
        author_pubkey: &[u8],
        version: u64,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), StorageError> {
        let v = checked_version(version)?;
        self.conn.execute(
            "INSERT INTO account_state (author_pubkey, version, payload, signature, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(author_pubkey) DO UPDATE SET
               version=excluded.version, payload=excluded.payload,
               signature=excluded.signature, updated_at=excluded.updated_at",
            params![author_pubkey, v, payload, signature, now_secs()],
        )?;
        Ok(())
    }

    /// Returns per-account state by `author_pubkey`, if any.
    pub fn get_account_state(
        &self,
        author_pubkey: &[u8],
    ) -> Result<Option<AccountStateRecord>, StorageError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT author_pubkey, version, payload, signature, updated_at
             FROM account_state WHERE author_pubkey = ?1",
        )?;
        Ok(stmt
            .query_row(params![author_pubkey], map_account_state_row)
            .optional()?)
    }

    /// All local account-state records (by construction, exactly one — for the
    /// own account: `process_account_state` stores only author==own keyset). For
    /// push (the engine does not know the own pubkey directly).
    pub fn list_account_states(&self) -> Result<Vec<AccountStateRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT author_pubkey, version, payload, signature, updated_at FROM account_state",
        )?;
        let rows = stmt
            .query_map([], map_account_state_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // --- structural integrity check ---

    /// Structural DB check (read-only): SQLCipher page HMAC + orphans (items
    /// with no row in `vaults`) + domain invariants (version≥1,
    /// `author_pubkey` length==32, signature length, tombstone⇒empty content).
    /// Pulls only lengths and ids from the DB (via `length(col)`), not the blobs
    /// themselves — the report contains no secrets/ciphertext.
    pub fn check_consistency(&self) -> Result<ConsistencyReport, StorageError> {
        let mut issues = Vec::new();
        let integrity_ok = self.integrity_ok()?;

        // Orphans: an item whose vault_id is absent from the vaults table.
        self.check_orphan_items(&mut issues)?;

        // Domain invariants — lengths/versions only, without selecting blobs.
        self.check_item_invariants(&mut issues)?;

        // Stale history: a version archive exists while the item itself is
        // deleted (tombstone) or absent — the old plaintext must not outlive the
        // deletion of the secret.
        self.check_stale_history(&mut issues)?;

        // The same length() invariants (author_pubkey/signature, version/epoch)
        // for the remaining signed tables — previously the structural audit
        // covered only items, and a forged-shaped vault/history/membership row
        // passed it unnoticed (the signature is verified in the vault layer
        // anyway; this is just structural-audit completeness). Without selecting
        // blobs — lengths only.
        self.check_signed_table_lens(&mut issues)?;

        Ok(ConsistencyReport {
            ok: integrity_ok && issues.is_empty(),
            integrity_ok,
            issues,
        })
    }

    /// Orphans: items whose `vault_id` has no row in `vaults`.
    fn check_orphan_items(&self, issues: &mut Vec<ConsistencyIssue>) -> Result<(), StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT i.vault_id, i.item_id FROM items i
             LEFT JOIN vaults v ON i.vault_id = v.vault_id
             WHERE v.vault_id IS NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (vid, iid) = row?;
            issues.push(ConsistencyIssue {
                kind: ConsistencyKind::OrphanItem,
                vault_id_hex: to_hex(&vid),
                item_id_hex: to_hex(&iid),
                detail: "item references no vault row".to_owned(),
            });
        }
        Ok(())
    }

    /// Domain invariants of `items` (lengths/versions only, no blobs).
    fn check_item_invariants(
        &self,
        issues: &mut Vec<ConsistencyIssue>,
    ) -> Result<(), StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT vault_id, item_id, version, tombstone,
                    length(content_blob), length(signature), length(author_pubkey)
             FROM items",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        for row in rows {
            let (vid, iid, version, tombstone, clen, slen, alen) = row?;
            let vhex = to_hex(&vid);
            let ihex = to_hex(&iid);
            let mut push = |kind, detail: String| {
                issues.push(ConsistencyIssue {
                    kind,
                    vault_id_hex: vhex.clone(),
                    item_id_hex: ihex.clone(),
                    detail,
                });
            };
            if version < 1 {
                push(ConsistencyKind::BadVersion, format!("version={version}"));
            }
            if alen != ED25519_PUBKEY_LEN {
                push(
                    ConsistencyKind::BadAuthorLen,
                    format!("author_pubkey length={alen}"),
                );
            }
            if slen < MIN_SIG_LEN {
                push(
                    ConsistencyKind::BadSignatureLen,
                    format!("signature length={slen}"),
                );
            }
            if tombstone != 0 && clen != 0 {
                push(
                    ConsistencyKind::TombstoneNotEmpty,
                    format!("tombstone with content length={clen}"),
                );
            }
        }
        Ok(())
    }

    /// Version history that outlived its item (tombstoned or absent).
    fn check_stale_history(&self, issues: &mut Vec<ConsistencyIssue>) -> Result<(), StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT h.vault_id, h.item_id FROM item_history h
             LEFT JOIN items i ON h.vault_id = i.vault_id AND h.item_id = i.item_id
             WHERE i.vault_id IS NULL OR i.tombstone = 1
             GROUP BY h.vault_id, h.item_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (vid, iid) = row?;
            issues.push(ConsistencyIssue {
                kind: ConsistencyKind::StaleHistory,
                vault_id_hex: to_hex(&vid),
                item_id_hex: to_hex(&iid),
                detail: "version history for a deleted/absent item".to_owned(),
            });
        }
        Ok(())
    }

    /// Length/version invariants of the other signed tables (lengths only, no blobs).
    fn check_signed_table_lens(
        &self,
        issues: &mut Vec<ConsistencyIssue>,
    ) -> Result<(), StorageError> {
        let mut push_lens = |table: &str,
                             vid: &[u8],
                             id: &[u8],
                             ver_or_epoch: i64,
                             ver_label: &str,
                             slen: i64,
                             alen: i64| {
            let vhex = to_hex(vid);
            let ihex = if id.is_empty() {
                String::new()
            } else {
                to_hex(id)
            };
            if ver_or_epoch < 1 {
                issues.push(ConsistencyIssue {
                    kind: ConsistencyKind::BadVersion,
                    vault_id_hex: vhex.clone(),
                    item_id_hex: ihex.clone(),
                    detail: format!("{table} {ver_label}={ver_or_epoch}"),
                });
            }
            if alen != ED25519_PUBKEY_LEN {
                issues.push(ConsistencyIssue {
                    kind: ConsistencyKind::BadAuthorLen,
                    vault_id_hex: vhex.clone(),
                    item_id_hex: ihex.clone(),
                    detail: format!("{table} author_pubkey length={alen}"),
                });
            }
            if slen < MIN_SIG_LEN {
                issues.push(ConsistencyIssue {
                    kind: ConsistencyKind::BadSignatureLen,
                    vault_id_hex: vhex,
                    item_id_hex: ihex,
                    detail: format!("{table} signature length={slen}"),
                });
            }
        };
        // vaults (item_id empty): version >= 1
        let mut s = self.conn.prepare(
            "SELECT vault_id, version, length(signature), length(author_pubkey) FROM vaults",
        )?;
        for row in s.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })? {
            let (vid, ver, slen, alen) = row?;
            push_lens("vault", &vid, &[], ver, "version", slen, alen);
        }
        // item_history: version >= 1
        let mut s = self.conn.prepare(
            "SELECT vault_id, item_id, version, length(signature), length(author_pubkey) FROM item_history",
        )?;
        for row in s.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })? {
            let (vid, iid, ver, slen, alen) = row?;
            push_lens("history", &vid, &iid, ver, "version", slen, alen);
        }
        // membership_manifests: key_epoch >= 1
        let mut s = self.conn.prepare(
            "SELECT vault_id, key_epoch, length(signature), length(author_pubkey) FROM membership_manifests",
        )?;
        for row in s.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })? {
            let (vid, epoch, slen, alen) = row?;
            push_lens("manifest", &vid, &[], epoch, "key_epoch", slen, alen);
        }
        // membership_grants: key_epoch >= 1 (member_pubkey acts as item_id)
        let mut s = self.conn.prepare(
            "SELECT vault_id, member_pubkey, key_epoch, length(signature), length(author_pubkey) FROM membership_grants",
        )?;
        for row in s.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })? {
            let (vid, member, epoch, slen, alen) = row?;
            push_lens("grant", &vid, &member, epoch, "key_epoch", slen, alen);
        }
        Ok(())
    }

    /// Structural DB check via `PRAGMA integrity_check` (works for both the
    /// encrypted and the in-memory DB; the HMAC level is covered by the vault
    /// layer's crypto verification). Returns `true` if the result is strictly `"ok"`.
    fn integrity_ok(&self) -> Result<bool, StorageError> {
        let res: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        Ok(res == "ok")
    }
}

// --- helpers ---

/// Versions are stored as SQLite INTEGER (i64). We reject out-of-range values
/// so as not to break monotonicity via sign overflow.
#[expect(
    clippy::map_err_ignore,
    reason = "TryFromIntError carries no data and VersionOutOfRange has no source field to keep it in"
)]
fn checked_version(v: u64) -> Result<i64, StorageError> {
    i64::try_from(v).map_err(|_| StorageError::VersionOutOfRange)
}

/// Converts a u64 read back from SQLite INTEGER. Every writer goes through
/// [`checked_version`], so a negative value means a corrupt row and is reported
/// as rusqlite's out-of-range error for `column`.
#[expect(
    clippy::map_err_ignore,
    reason = "TryFromIntError carries no data; the offending value is kept in IntegralValueOutOfRange"
)]
fn stored_u64(column: usize, v: i64) -> rusqlite::Result<u64> {
    u64::try_from(v).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, v))
}

/// Reads column `idx` as a u64 stored in SQLite INTEGER (see [`stored_u64`]).
fn get_u64(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    stored_u64(idx, row.get(idx)?)
}

/// Encodes bytes as hex (ids are open metadata; the report holds no secrets).
fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Current unix time (secs). Pre-epoch/broken clocks → 0 (the timestamp is informational).
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn map_cipher_error(e: rusqlite::Error) -> StorageError {
    if let rusqlite::Error::SqliteFailure(err, _) = &e {
        if err.code == rusqlite::ErrorCode::NotADatabase {
            return StorageError::WrongKeyOrCorrupt;
        }
    }
    StorageError::Sqlite(e)
}

fn map_vault_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultRecord> {
    let sync_i: i64 = row.get(1)?;
    let sync_target =
        SyncTarget::from_i64(sync_i).ok_or(rusqlite::Error::IntegralValueOutOfRange(1, sync_i))?;
    let cache_i: i64 = row.get(9)?;
    let cache_policy = CachePolicy::from_i64(cache_i)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(9, cache_i))?;
    Ok(VaultRecord {
        vault_id: row.get(0)?,
        sync_target,
        name_blob: row.get(2)?,
        wrapped_vk: row.get(3)?,
        version: get_u64(row, 4)?,
        tombstone: row.get::<_, i64>(5)? != 0,
        signature: row.get(6)?,
        author_pubkey: row.get(7)?,
        key_epoch: get_u64(row, 8)?,
        cache_policy,
        sync_tenant: row.get(10)?,
    })
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        seq: get_u64(row, 0)?,
        entry_blob: row.get(1)?,
        signature: row.get(2)?,
        author_pubkey: row.get(3)?,
        recorded_at: row.get(4)?,
    })
}

fn map_pinned_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PinnedMemberKey> {
    Ok(PinnedMemberKey {
        account_id: row.get(0)?,
        member_pubkey: row.get(1)?,
        fingerprint: row.get(2)?,
        added_at: row.get(3)?,
    })
}

fn map_vault_trust_anchor_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VaultTrustAnchor> {
    Ok(VaultTrustAnchor {
        vault_id: row.get(0)?,
        genesis_owner_pubkey: row.get(1)?,
        pinned_at: row.get(2)?,
    })
}

fn map_account_state_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountStateRecord> {
    Ok(AccountStateRecord {
        author_pubkey: row.get(0)?,
        version: get_u64(row, 1)?,
        payload: row.get(2)?,
        signature: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

fn map_manifest_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MembershipManifest> {
    Ok(MembershipManifest {
        vault_id: row.get(0)?,
        key_epoch: get_u64(row, 1)?,
        manifest_blob: row.get(2)?,
        signature: row.get(3)?,
        author_pubkey: row.get(4)?,
    })
}

fn map_grant_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MembershipGrant> {
    let role_i: i64 = row.get(3)?;
    let role =
        MemberRole::from_i64(role_i).ok_or(rusqlite::Error::IntegralValueOutOfRange(3, role_i))?;
    Ok(MembershipGrant {
        vault_id: row.get(0)?,
        member_pubkey: row.get(1)?,
        key_epoch: get_u64(row, 2)?,
        role,
        not_after: row.get(4)?,
        wrapped_vk: row.get(5)?,
        signature: row.get(6)?,
        author_pubkey: row.get(7)?,
    })
}

fn map_item_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ItemRecord> {
    Ok(ItemRecord {
        vault_id: row.get(0)?,
        item_id: row.get(1)?,
        item_type: row.get::<_, u32>(2)?,
        content_blob: row.get(3)?,
        wrapped_item_key: row.get(4)?,
        version: get_u64(row, 5)?,
        tombstone: row.get::<_, i64>(6)? != 0,
        signature: row.get(7)?,
        author_pubkey: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        key_epoch: get_u64(row, 11)?,
    })
}

#[cfg(test)]
mod purge_tests {
    use super::*;

    fn st() -> Storage {
        Storage::open_in_memory(&[9_u8; 32]).unwrap()
    }

    fn vrec(id: &[u8]) -> VaultRecord {
        VaultRecord {
            vault_id: id.to_vec(),
            sync_target: SyncTarget::Cloud,
            name_blob: vec![1, 2, 3],
            wrapped_vk: vec![4, 5, 6],
            version: 1,
            tombstone: false,
            signature: vec![0_u8; 67],
            author_pubkey: vec![0_u8; 32],
            key_epoch: 1,
            cache_policy: CachePolicy::OfflineAllowed,
            sync_tenant: Vec::new(),
        }
    }
    fn irec(vid: &[u8], iid: &[u8]) -> ItemRecord {
        ItemRecord {
            vault_id: vid.to_vec(),
            item_id: iid.to_vec(),
            item_type: 1,
            content_blob: vec![7, 8, 9],
            wrapped_item_key: vec![1, 1, 1],
            version: 1,
            tombstone: false,
            signature: vec![0_u8; 67],
            author_pubkey: vec![0_u8; 32],
            created_at: 0,
            updated_at: 0,
            key_epoch: 1,
        }
    }

    #[test]
    fn purge_vault_data_removes_all_rows() {
        let s = st();
        let vid = b"vault-purge".to_vec();
        let other = b"vault-keep".to_vec();
        // target vault: record + item + history + manifest + grant
        s.put_vault(&vrec(&vid)).unwrap();
        s.put_item(&irec(&vid, b"i1")).unwrap();
        // history: put a new version with keep-history
        let mut i2 = irec(&vid, b"i1");
        i2.version = 2;
        s.archive_and_put(&i2, 20).unwrap();
        s.put_membership_manifest(&MembershipManifest {
            vault_id: vid.clone(),
            key_epoch: 1,
            manifest_blob: vec![1],
            signature: vec![0_u8; 67],
            author_pubkey: vec![0_u8; 32],
        })
        .unwrap();
        s.put_membership_grant(&MembershipGrant {
            vault_id: vid.clone(),
            member_pubkey: vec![2_u8; 32],
            key_epoch: 1,
            role: MemberRole::Editor,
            not_after: 0,
            wrapped_vk: vec![3],
            signature: vec![0_u8; 67],
            author_pubkey: vec![0_u8; 32],
        })
        .unwrap();
        s.set_vault_epoch_floor(&vid, 1).unwrap();
        // another vault — must NOT be affected
        s.put_vault(&vrec(&other)).unwrap();
        s.put_item(&irec(&other, b"keep")).unwrap();

        s.purge_vault_data(&vid).unwrap();

        // target vault wiped from all tables
        assert!(s.get_vault(&vid).unwrap().is_none());
        assert!(s.list_items_including_tombstones(&vid).unwrap().is_empty());
        assert!(s.list_all_history(&vid).unwrap().is_empty());
        assert!(s.get_membership_manifest(&vid, 1).unwrap().is_none());
        assert!(s.list_membership_grants(&vid, 1).unwrap().is_empty());
        assert!(s.get_vault_epoch_floor(&vid).unwrap().is_none());
        // neighboring vault intact
        assert!(s.get_vault(&other).unwrap().is_some());
        assert_eq!(s.list_items(&other).unwrap().len(), 1);
    }

    #[test]
    fn dirty_bound_queries_with_an_empty_tenant_return_no_local_vault() {
        let s = st();
        let local = b"vault-local".to_vec();
        let mut rec = vrec(&local);
        rec.sync_target = SyncTarget::Local;
        s.put_vault(&rec).unwrap();
        s.put_item(&irec(&local, b"item")).unwrap();
        s.mark_vault_dirty(&local).unwrap();
        s.mark_item_dirty(&local, b"item").unwrap();
        assert!(s.list_dirty_bound_vaults(b"").unwrap().is_empty());
        assert!(s.list_dirty_bound_item_versions(b"").unwrap().is_empty());
    }

    /// The delete that bypasses the version's monotonicity takes exactly the
    /// unpushed edit it names: a pushed row, another version or another
    /// author's row stays.
    #[test]
    fn discard_unpushed_item_drops_only_the_named_dirty_edit() {
        let s = st();
        let vid = b"vault-d".to_vec();
        let me = vec![0_u8; 32];
        s.put_vault(&vrec(&vid)).unwrap();
        let mut edit = irec(&vid, b"edit");
        edit.version = 5;
        s.put_item(&edit).unwrap();
        s.mark_item_dirty(&vid, b"edit").unwrap();
        s.put_item(&irec(&vid, b"pushed")).unwrap(); // dirty = 0: on the server
        let mut theirs = irec(&vid, b"theirs");
        theirs.author_pubkey = vec![1_u8; 32];
        s.put_item(&theirs).unwrap();
        s.mark_item_dirty(&vid, b"theirs").unwrap();

        assert!(!s.discard_unpushed_item(&vid, b"edit", 4, &me).unwrap());
        assert!(!s.discard_unpushed_item(&vid, b"pushed", 1, &me).unwrap());
        assert!(!s.discard_unpushed_item(&vid, b"theirs", 1, &me).unwrap());
        assert!(s.discard_unpushed_item(&vid, b"edit", 5, &me).unwrap());

        assert!(s.get_item(&vid, b"edit").unwrap().is_none());
        // Gone for good: an older version of the item may now be stored again.
        s.put_item(&irec(&vid, b"edit")).unwrap();
        assert!(s.get_item(&vid, b"pushed").unwrap().is_some());
        assert!(s.get_item(&vid, b"theirs").unwrap().is_some());
    }

    #[test]
    fn nested_transaction_is_decided_by_the_outer_one() {
        let s = st();
        let (a, b) = (b"vault-a".to_vec(), b"vault-b".to_vec());
        // The inner transaction succeeds, the outer one then fails: nothing stays.
        let r: Result<(), StorageError> = s.transaction(|| {
            s.put_vault(&vrec(&a))?;
            s.transaction(|| s.put_vault(&vrec(&b)))?;
            Err(StorageError::BadKeyLength)
        });
        assert!(r.is_err());
        assert!(s.get_vault(&a).unwrap().is_none());
        assert!(s.get_vault(&b).unwrap().is_none());
        // The inner one fails, the outer one goes on: only the inner writes are undone.
        s.transaction(|| {
            s.put_vault(&vrec(&a))?;
            let inner: Result<(), StorageError> = s.transaction(|| {
                s.put_vault(&vrec(&b))?;
                Err(StorageError::BadKeyLength)
            });
            assert!(inner.is_err());
            Ok::<(), StorageError>(())
        })
        .unwrap();
        assert!(s.get_vault(&a).unwrap().is_some());
        assert!(s.get_vault(&b).unwrap().is_none());
    }

    #[test]
    fn sync_tenant_roundtrips_and_binds_only_unbound_cloud() {
        let s = st();
        // legacy cloud vault: sync_tenant empty (as after a schema migration of old data).
        let legacy = b"vault-legacy".to_vec();
        s.put_vault(&vrec(&legacy)).unwrap();
        assert!(s
            .get_vault(&legacy)
            .unwrap()
            .unwrap()
            .sync_tenant
            .is_empty());

        // local vault: also an empty sync_tenant, but must NOT be bound.
        let mut local = vrec(b"vault-local");
        local.sync_target = SyncTarget::Local;
        s.put_vault(&local).unwrap();

        // a cloud vault already bound to a DIFFERENT server — the migration must not overwrite it.
        let mut bound = vrec(b"vault-bound");
        bound.sync_tenant = b"tenant-B".to_vec();
        s.put_vault(&bound).unwrap();

        let n = s.bind_unbound_cloud_vaults(b"tenant-A").unwrap();
        assert_eq!(n, 1, "only the one unbound cloud vault is bound");
        assert_eq!(
            s.get_vault(&legacy).unwrap().unwrap().sync_tenant,
            b"tenant-A".to_vec()
        );
        // local untouched; already-bound cloud not overwritten.
        assert!(s
            .get_vault(b"vault-local")
            .unwrap()
            .unwrap()
            .sync_tenant
            .is_empty());
        assert_eq!(
            s.get_vault(b"vault-bound").unwrap().unwrap().sync_tenant,
            b"tenant-B".to_vec()
        );

        // a repeat call is idempotent (the already-bound legacy vault no longer counts as unbound).
        assert_eq!(s.bind_unbound_cloud_vaults(b"tenant-A").unwrap(), 0);
    }
}
