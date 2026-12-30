//! Native consumer for the offline, synthetic iPhone demo.
//! The only persistent object is a single, biometric-protected Keychain item.

#[cfg(target_os = "ios")]
mod keychain;

use std::{cell::Cell, sync::Mutex};

use ente_core::{
    Session,
    crypto::{Key, SecretKey, SecretVec, blob},
    http::ApiConfig,
};
use luma_auth::{
    Account, Cache, DisplayCode, Error, Handle, Invalidation, Item, Replica, Storage, Vault,
};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum UnlockError {
    #[error("biometric authentication required")]
    Authentication,
    #[error("protected storage unavailable")]
    Unavailable,
    #[error("invalid demo data")]
    Invalid,
}

/// Only the OS implementation may return protected bytes to the app.
trait Device {
    fn read(&self) -> Result<Option<SecretVec>, UnlockError>;
    fn install(&self, bytes: &[u8]) -> Result<(), UnlockError>;
}

struct Keychain;

#[cfg(not(target_os = "ios"))]
impl Device for Keychain {
    fn read(&self) -> Result<Option<SecretVec>, UnlockError> {
        Err(UnlockError::Unavailable)
    }
    fn install(&self, _: &[u8]) -> Result<(), UnlockError> {
        Err(UnlockError::Unavailable)
    }
}

// The OS protects this entire item, including the disposable master key.
// This self-contained format is only for small, public synthetic fixtures.
fn provision() -> Result<SecretVec, UnlockError> {
    let master = Key::generate();
    let replica = luma_auth::synthetic_replica(&master).map_err(|_| UnlockError::Invalid)?;
    let sealed =
        blob::encrypt_json_combined(&replica, &master).map_err(|_| UnlockError::Invalid)?;
    let mut bytes = Vec::with_capacity(Key::BYTES + sealed.len());
    bytes.extend_from_slice(master.as_bytes());
    bytes.extend_from_slice(&sealed);
    Ok(bytes.into())
}

struct Snapshot(Cell<Option<Replica>>);

impl Cache for Snapshot {
    fn load(&self) -> luma_auth::Result<Option<Replica>> {
        Ok(self.0.take())
    }

    fn replace(&mut self, _: &Replica) -> luma_auth::Result<()> {
        Err(Error::Storage)
    }

    fn invalidate(&mut self, _: Invalidation) -> luma_auth::Result<()> {
        Err(Error::Storage)
    }
}

struct Offline {
    account: Account,
    revision: Uuid,
    snapshot: Mutex<Snapshot>,
}

impl Storage for Offline {
    fn with_current<T>(
        &self,
        account: &Account,
        revision: Uuid,
        access: impl FnOnce(&mut dyn Cache) -> luma_auth::Result<T>,
    ) -> luma_auth::Result<T> {
        if account != &self.account || revision != self.revision {
            return Err(Error::InvalidSession);
        }
        access(&mut *self.snapshot.lock().map_err(|_| Error::Storage)?)
    }
}

/// Single unlock generation. No session, token, master key, or network API
/// survives construction. Dropping the owner also drops the unlocked view.
pub struct Login {
    vault: Vault<Offline>,
    handle: Handle,
}

impl Login {
    /// Blocking Keychain access. Call off the main actor.
    pub fn unlock_demo() -> Result<Self, UnlockError> {
        static OPENING: Mutex<()> = Mutex::new(());
        let _guard = OPENING.try_lock().map_err(|_| UnlockError::Unavailable)?;
        Self::open(&Keychain)
    }

    fn open(device: &impl Device) -> Result<Self, UnlockError> {
        let bytes = match device.read()? {
            Some(bytes) => bytes,
            None => {
                device.install(&provision()?)?;
                // First launch must pass the same biometric gate as restarts.
                device.read()?.ok_or(UnlockError::Unavailable)?
            }
        };
        let (master, sealed) = bytes
            .split_at_checked(Key::BYTES)
            .ok_or(UnlockError::Invalid)?;
        let master = Key::try_from_slice(master).map_err(|_| UnlockError::Invalid)?;
        let replica: Replica =
            blob::decrypt_json_combined(sealed, &master).map_err(|_| UnlockError::Invalid)?;
        drop(bytes);

        let session = Session::new(
            ApiConfig::new("http://127.0.0.1:1".into()),
            1,
            master,
            Key::generate(),
            SecretKey::generate(),
            None,
        )
        .map_err(|_| UnlockError::Unavailable)?;
        let revision = Uuid::new_v4();
        let vault = Vault::new(Offline {
            account: Account::of(&session).map_err(|_| UnlockError::Invalid)?,
            revision,
            snapshot: Mutex::new(Snapshot(Cell::new(Some(replica)))),
        });
        let handle = vault
            .unlock(&session, revision)
            .map_err(|_| UnlockError::Invalid)?;
        Ok(Self { vault, handle })
    }

    pub fn entries(&self, query: &str) -> luma_auth::Result<Vec<Item>> {
        self.vault.search(&self.handle, query)
    }

    pub fn code(&self, id: Uuid, unix_seconds: u64) -> luma_auth::Result<DisplayCode> {
        self.vault
            .codes(&self.handle, &[id], unix_seconds)?
            .pop()
            .ok_or(Error::UnknownId)
    }

    pub fn lock(&self) -> luma_auth::Result<()> {
        self.vault.lock()
    }
}

#[cfg(test)]
mod tests;
