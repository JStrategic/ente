use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use ente_auth::WrappedKey;
use ente_core::{
    Session, b64,
    crypto::{Key, blob, secretbox},
};
use luma_auth::{Account, Cache, Error, Invalidation, Replica, Result, State, Storage};
use tempfile::NamedTempFile;
use uuid::Uuid;

/// Synthetic consumer. Selection changes and atomic file publication share
/// one gate. The caller supplies a local device key independently of Museum.
#[derive(Clone)]
pub struct Store(pub Arc<Mutex<Disk>>);

pub struct Disk {
    root: PathBuf,
    key: Arc<Key>,
    account: Account,
    pub revision: Option<Uuid>,
    pub fail_commit: bool,
}

impl Store {
    pub fn new(root: &Path, key: Arc<Key>, session: &Session, revision: Uuid) -> Self {
        Self(Arc::new(Mutex::new(Disk {
            root: root.to_owned(),
            key,
            account: Account::of(session).unwrap(),
            revision: Some(revision),
            fail_commit: false,
        })))
    }

    pub fn select(&self, session: &Session, revision: Uuid) {
        let mut disk = self.0.lock().unwrap();
        disk.account = Account::of(session).unwrap();
        disk.revision = Some(revision);
    }

    pub fn state(&self) -> State {
        self.0
            .lock()
            .unwrap()
            .load()
            .unwrap()
            .map_or(State::NoSnapshot, |replica| replica.state())
    }
}

impl Storage for Store {
    fn with_current<T>(
        &self,
        account: &Account,
        revision: Uuid,
        access: impl FnOnce(&mut dyn Cache) -> Result<T>,
    ) -> Result<T> {
        let mut disk = self.0.lock().map_err(|_| Error::Storage)?;
        if &disk.account != account || disk.revision != Some(revision) {
            return Err(Error::InvalidSession);
        }
        access(&mut *disk)
    }
}

impl Disk {
    pub fn path(&self) -> PathBuf {
        let server = b64::encode_url_safe(self.account.server.as_bytes());
        self.root.join(format!("{server}-{}", self.account.user_id))
    }
}

impl Cache for Disk {
    fn load(&self) -> Result<Option<Replica>> {
        match fs::read(self.path()) {
            Ok(bytes) => blob::decrypt_json_combined(&bytes, &self.key)
                .map(Some)
                .map_err(|_| Error::Storage),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Error::Storage),
        }
    }

    fn replace(&mut self, replica: &Replica) -> Result<()> {
        let bytes = blob::encrypt_json_combined(replica, &self.key).map_err(|_| Error::Storage)?;
        let mut temp = NamedTempFile::new_in(&self.root).map_err(|_| Error::Storage)?;
        temp.write_all(&bytes).map_err(|_| Error::Storage)?;
        temp.as_file().sync_all().map_err(|_| Error::Storage)?;
        if self.fail_commit {
            return Err(Error::Storage);
        }
        temp.persist(self.path()).map_err(|_| Error::Storage)?;
        Ok(())
    }

    fn invalidate(&mut self, reason: Invalidation) -> Result<()> {
        self.revision = None;
        if reason == Invalidation::Logout
            && let Err(e) = fs::remove_file(self.path())
            && e.kind() != ErrorKind::NotFound
        {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

pub fn wrap(session: &Session, key: &Key) -> WrappedKey {
    let wrapped = secretbox::encrypt(key.as_bytes(), &session.master_key);
    WrappedKey {
        encrypted_key: b64::encode(&wrapped.encrypted_data),
        header: b64::encode(wrapped.nonce.as_bytes()),
    }
}

pub fn encrypt(key: &Key, record: &serde_json::Value) -> (String, String) {
    let encrypted = blob::encrypt_json(record, key).unwrap();
    (
        b64::encode(&encrypted.encrypted_data),
        b64::encode(encrypted.decryption_header.as_bytes()),
    )
}
