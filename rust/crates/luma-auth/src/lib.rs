//! Offline reads and transactional, read-only refresh for Ente Auth.
//!
//! Share one [`Vault`] per consumer login store. Pass borrowed sessions from
//! the account layer. Only [`Handle`], [`State`], [`Item`] and [`DisplayCode`]
//! belong at the presentation boundary. See the crate README for lifecycle rules.

mod replica;
mod view;

use std::sync::{Mutex, MutexGuard};

use ente_core::{Session, http};
use uuid::Uuid;

#[cfg(feature = "synthetic")]
pub use replica::synthetic_replica;
pub use replica::{Account, Cache, Invalidation, Replica, Storage};
use view::View;
pub use view::{DisplayCode, Item, ItemKind};

pub type Result<T> = std::result::Result<T, Error>;

/// Sanitized failures. Network errors never carry a response body or URL.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("locked or superseded handle")]
    Locked,
    #[error("inactive or mismatched login")]
    InvalidSession,
    #[error("session revoked")]
    Revoked,
    #[error("authentication rejected without confirmed revocation")]
    Unauthorized,
    #[error("service unavailable")]
    Unavailable,
    #[error("invalid server response")]
    InvalidResponse,
    #[error("local storage failure")]
    Storage,
    #[error("cannot open the Auth key")]
    InvalidKey,
    #[error("key changed during refresh")]
    KeyChanged,
    #[error("invalid diff cursor")]
    InvalidDiff,
    #[error("unknown entry")]
    UnknownId,
    #[error("HOTP is unsupported")]
    UnsupportedHotp,
    #[error("malformed entry")]
    Malformed,
    #[error("expiration out of range")]
    InvalidTime,
}

impl From<ente_auth::Error> for Error {
    fn from(error: ente_auth::Error) -> Self {
        match error {
            ente_auth::Error::Http(http::Error::Api {
                status: 401, code, ..
            }) if code == "AUTH_TOKEN_INVALID" => Self::Revoked,
            ente_auth::Error::Http(e) if e.status_code() == Some(401) => Self::Unauthorized,
            ente_auth::Error::Http(e)
                if e.is_retryable() || matches!(e, http::Error::Network(_)) =>
            {
                Self::Unavailable
            }
            ente_auth::Error::InvalidDiff(_) => Self::InvalidDiff,
            _ => Self::InvalidResponse,
        }
    }
}

/// A fresh offline unlock differs from a server-confirmed absent Auth key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    NoSnapshot,
    MissingKey,
    Ready { cursor: i64 },
}

/// Opaque capability for exactly one unlock. Contains no session or seeds.
pub struct Handle(Uuid);

struct Active {
    generation: Uuid,
    account: Account,
    revision: Uuid,
    state: State,
    view: View,
}

/// One selected login. The publication lock is never held across an await.
pub struct Vault<S> {
    storage: S,
    active: Mutex<Option<Active>>,
    refresh: tokio::sync::Mutex<()>,
}

impl<S: Storage> Vault<S> {
    /// Create a locked vault backed by consumer-owned storage.
    pub fn new(storage: S) -> Self {
        Self {
            storage,
            active: Mutex::new(None),
            refresh: tokio::sync::Mutex::new(()),
        }
    }

    fn guard(&self) -> Result<MutexGuard<'_, Option<Active>>> {
        self.active.lock().map_err(|_| Error::Locked)
    }

    /// Open the last complete publication without making network requests.
    /// Use the credential revision from the same opened session.
    pub fn unlock(&self, session: &Session, revision: Uuid) -> Result<Handle> {
        let mut slot = self.guard()?;
        *slot = None;
        let account = Account::of(session)?;
        self.storage.with_current(&account, revision, |cache| {
            let (state, view) = match Replica::load(cache, &account)? {
                Some(saved) => (saved.state(), View::open(&saved, &session.master_key)?),
                None => (State::NoSnapshot, View::default()),
            };
            let generation = Uuid::new_v4();
            *slot = Some(Active {
                generation,
                account: account.clone(),
                revision,
                state,
                view,
            });
            Ok(Handle(generation))
        })
    }

    fn access<T>(
        &self,
        handle: &Handle,
        f: impl FnOnce(&mut Active, &mut dyn Cache) -> Result<T>,
    ) -> Result<T> {
        let mut slot = self.guard()?;
        let active = slot
            .as_mut()
            .filter(|a| a.generation == handle.0)
            .ok_or(Error::Locked)?;
        let account = active.account.clone();
        let result = self
            .storage
            .with_current(&account, active.revision, |cache| f(active, cache));
        if matches!(result, Err(Error::InvalidSession)) {
            *slot = None;
        }
        result
    }

    /// Read the server key and every diff page. Only a complete candidate can
    /// replace the durable replica and the visible view. No vault mutations.
    pub async fn refresh(
        &self,
        handle: &Handle,
        session: &Session,
        revision: Uuid,
    ) -> Result<State> {
        let _serial = self.refresh.lock().await;
        let saved = self.access(handle, |active, cache| {
            if active.revision != revision || active.account != Account::of(session)? {
                return Err(Error::InvalidSession);
            }
            Replica::load(cache, &active.account)
        })?;
        let staged = Replica::stage(session, saved, || self.state(handle).map(drop)).await;
        if matches!(staged, Err(Error::Revoked)) {
            self.invalidate(handle, Invalidation::Revoked)?;
            return Err(Error::Revoked);
        }
        self.access(handle, |active, cache| {
            let next = staged?;
            let view = View::open(&next, &session.master_key)?;
            cache.replace(&next)?;
            active.state = next.state();
            active.view = view;
            Ok(active.state)
        })
    }

    /// Inspect the current complete publication.
    pub fn state(&self, handle: &Handle) -> Result<State> {
        self.access(handle, |active, _| Ok(active.state))
    }

    /// List non-trashed items, pinned first with stable ID order in each group.
    pub fn list(&self, handle: &Handle) -> Result<Vec<Item>> {
        self.search(handle, "")
    }

    /// Match all case-insensitive words across issuer, account and tags in memory.
    pub fn search(&self, handle: &Handle, query: &str) -> Result<Vec<Item>> {
        self.access(handle, |active, _| Ok(active.view.search(query)))
    }

    /// Generate exactly the requested IDs, in order, at the given Unix second.
    /// Any unknown or unavailable ID fails the entire request.
    pub fn codes(&self, handle: &Handle, ids: &[Uuid], time: u64) -> Result<Vec<DisplayCode>> {
        self.access(handle, |active, _| {
            ids.iter()
                .map(|&id| active.view.generate(id, time))
                .collect()
        })
    }

    /// Discard all unlocked state, retaining the last encrypted publication.
    pub fn lock(&self) -> Result<()> {
        *self.guard()? = None;
        Ok(())
    }

    /// Disable the current login and forget its cached replica locally.
    pub fn logout(&self, handle: &Handle) -> Result<()> {
        self.invalidate(handle, Invalidation::Logout)
    }

    fn invalidate(&self, handle: &Handle, reason: Invalidation) -> Result<()> {
        let mut slot = self.guard()?;
        let active = slot
            .as_ref()
            .filter(|a| a.generation == handle.0)
            .ok_or(Error::Locked)?;
        let result = self
            .storage
            .with_current(&active.account, active.revision, |cache| {
                cache.invalidate(reason)
            });
        *slot = None;
        result
    }
}
