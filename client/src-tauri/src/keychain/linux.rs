//! Secret Service adapter for the default-target entries written by keyring 3.
//! Never use keyring's Linux default here: it is now the volatile keyutils store.
use std::collections::HashMap;

use keyring::{Error, Result};
use secret_service::{
    blocking::{Item, SecretService},
    EncryptionType, Error as ServiceError,
};

pub(crate) struct Entry {
    service: String,
    user: String,
}

fn backend(err: ServiceError) -> Error {
    if matches!(
        err,
        ServiceError::Locked
            | ServiceError::NoResult
            | ServiceError::Prompt
            | ServiceError::PromptDisconnected
            | ServiceError::Unavailable
    ) {
        Error::NoStorageAccess(Box::new(err))
    } else {
        Error::PlatformFailure(Box::new(err))
    }
}

impl Entry {
    pub(crate) fn new(service: &str, user: &str) -> Result<Self> {
        Ok(Self {
            service: service.into(),
            user: user.into(),
        })
    }

    fn connect() -> Result<SecretService<'static>> {
        SecretService::connect(EncryptionType::Dh).map_err(backend)
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        HashMap::from([
            ("service", self.service.as_str()),
            ("username", self.user.as_str()),
            ("target", "default"),
        ])
    }

    // Only a successful search with no matches means NoEntry. In particular,
    // a locked, unavailable or ambiguous store must never trigger creation.
    fn with_item<T>(
        &self,
        store: &SecretService<'_>,
        action: impl FnOnce(&Item<'_>) -> std::result::Result<T, ServiceError>,
    ) -> Result<T> {
        let mut attrs = self.attributes();
        let found = store.search_items(attrs.clone()).map_err(backend)?;
        let ambiguous =
            || Error::PlatformFailure("multiple matching Secret Service entries".into());
        match (found.unlocked.as_slice(), found.locked.as_slice()) {
            ([item], []) => action(item).map_err(backend),
            ([], [item]) => {
                item.unlock().map_err(backend)?;
                action(item).map_err(backend)
            }
            ([], []) => {
                // Older keyring records lacked target. Search only the default
                // collection, just as keyring 3 did.
                attrs.remove("target");
                let collection = store.get_default_collection().map_err(backend)?;
                let items = collection.search_items(attrs).map_err(backend)?;
                match items.as_slice() {
                    [] => Err(Error::NoEntry),
                    [item] => action(item).map_err(backend),
                    _ => Err(ambiguous()),
                }
            }
            _ => Err(ambiguous()),
        }
    }

    pub(crate) fn get_password(&self) -> Result<String> {
        let store = Self::connect()?;
        let bytes = self.with_item(&store, |item: &Item<'_>| item.get_secret())?;
        String::from_utf8(bytes).map_err(|e| Error::BadEncoding(e.into_bytes()))
    }

    pub(crate) fn set_password(&self, value: &str) -> Result<()> {
        let store = Self::connect()?;
        match self.with_item(&store, |item| {
            item.set_secret(value.as_bytes(), "text/plain")
        }) {
            Err(Error::NoEntry) => {}
            result => return result,
        }
        let collection = store.get_default_collection().map_err(backend)?;
        if collection.is_locked().map_err(backend)? {
            collection.unlock().map_err(backend)?;
        }
        let mut attrs = self.attributes();
        attrs.insert("application", "rust-keyring");
        let label = format!("{}@{}:default (keyring v3.6.3)", self.user, self.service);
        collection
            .create_item(&label, attrs, value.as_bytes(), true, "text/plain")
            .map_err(backend)?;
        Ok(())
    }

    pub(crate) fn delete_credential(&self) -> Result<()> {
        let store = Self::connect()?;
        self.with_item(&store, |item: &Item<'_>| item.delete())
    }
}
