use std::collections::BTreeMap;

use ente_auth::{DiffPage, WrappedKey};
use ente_core::{Session, urls::normalize_api_origin};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Error, Result, State};

/// The normalized API origin (including any path prefix) and Museum user ID.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub server: String,
    pub user_id: i64,
}

impl Account {
    /// Derive the namespace from the session used for the actual requests.
    pub fn of(session: &Session) -> Result<Self> {
        Ok(Self {
            server: normalize_api_origin(session.api.origin()).ok_or(Error::InvalidSession)?,
            user_id: session.user_id,
        })
    }
}

/// The consumer owns login selection, revision checks and durable storage.
/// Hold the selection/revision guard throughout the callback. Return
/// [`Error::InvalidSession`] without invoking it for stale or inactive logins.
/// Do not reenter the vault or report a failure after a successful commit.
pub trait Storage {
    fn with_current<T>(
        &self,
        account: &Account,
        revision: Uuid,
        access: impl FnOnce(&mut dyn Cache) -> Result<T>,
    ) -> Result<T>;
}

/// Access to one account under the consumer's login guard. No network I/O.
pub trait Cache {
    /// Only the last complete publication, if any.
    fn load(&self) -> Result<Option<Replica>>;
    /// Atomically replace the entire replica. Errors must leave the old one intact.
    fn replace(&mut self, replica: &Replica) -> Result<()>;
    /// Disable this revision. On logout also remove its local replica.
    fn invalidate(&mut self, reason: Invalidation) -> Result<()>;
}

/// Local lifecycle changes. Neither performs a remote logout.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Invalidation {
    Logout,
    Revoked,
}

/// Rust-only persistence value. Contains wrapped key, ciphertexts, IDs and
/// synchronization metadata. Consumers choose their own schema and must
/// protect the integrity and privacy of the complete value at rest.
#[derive(Serialize, Deserialize)]
pub struct Replica {
    account: Account,
    pub(crate) key: Option<WrappedKey>,
    cursor: i64,
    pub(crate) rows: BTreeMap<Uuid, Row>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Row {
    pub data: Option<String>,
    pub header: Option<String>,
}

impl Replica {
    pub(crate) fn load(cache: &dyn Cache, account: &Account) -> Result<Option<Self>> {
        let saved = cache.load()?;
        if let Some(value) = &saved
            && (&value.account != account
                || value.cursor < 0
                || (value.key.is_none() && value.cursor != 0)
                || (value.cursor == 0 && !value.rows.is_empty()))
        {
            return Err(Error::Storage);
        }
        Ok(saved)
    }

    /// Cursor and key availability of this complete publication.
    pub fn state(&self) -> State {
        if self.key.is_some() {
            State::Ready {
                cursor: self.cursor,
            }
        } else {
            State::MissingKey
        }
    }

    pub(crate) async fn stage(
        session: &Session,
        saved: Option<Self>,
        check: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        let key = ente_auth::fetch_key(session).await?;
        check()?;
        let mut next = match saved {
            Some(old) if old.key == key => old,
            _ => Self {
                account: Account::of(session)?,
                key,
                cursor: 0,
                rows: BTreeMap::new(),
            },
        };
        if next.key.is_none() {
            return Ok(next);
        }
        loop {
            let page = ente_auth::diff(session, next.cursor).await?;
            check()?;
            if !next.apply(page)? {
                break;
            }
        }
        // A rotation while walking pages invalidates the whole candidate.
        if ente_auth::fetch_key(session).await? != next.key {
            return Err(Error::KeyChanged);
        }
        Ok(next)
    }

    fn apply(&mut self, page: DiffPage) -> Result<bool> {
        if page.next_cursor < self.cursor
            || (page.next_cursor == self.cursor && (page.has_more || !page.entities.is_empty()))
        {
            return Err(Error::InvalidDiff);
        }
        for entity in page.entities {
            if entity.is_deleted {
                self.rows.remove(&entity.id);
            } else {
                self.rows.insert(
                    entity.id,
                    Row {
                        data: entity.encrypted_data,
                        header: entity.header,
                    },
                );
            }
        }
        self.cursor = page.next_cursor;
        Ok(page.has_more)
    }
}

/// Local fixture for the native demo. No account, URI, or endpoint input.
/// These public test vectors cannot protect real accounts.
#[cfg(feature = "synthetic")]
pub fn synthetic_replica(master: &ente_core::crypto::Key) -> Result<Replica> {
    use ente_core::{
        b64,
        crypto::{Key, blob, secretbox},
    };

    let key = Key::generate();
    let wrapped = secretbox::encrypt(key.as_bytes(), master);
    let mut rows = BTreeMap::new();
    for (id, uri) in [
        (
            1,
            r#"otpauth://totp/Google:alex%40example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&codeDisplay={"pinned":true,"tags":["Work"]}"#,
        ),
        (
            2,
            "otpauth://totp/Google:taylor%40example.org?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
        ),
        (
            3,
            "otpauth://steam/Steam:orbit?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ),
    ] {
        let encrypted = blob::encrypt_json(&uri, &key).map_err(|_| Error::Storage)?;
        rows.insert(
            Uuid::from_u128(id),
            Row {
                data: Some(b64::encode(&encrypted.encrypted_data)),
                header: Some(b64::encode(encrypted.decryption_header.as_bytes())),
            },
        );
    }
    Ok(Replica {
        account: Account {
            server: "http://127.0.0.1:1".into(),
            user_id: 1,
        },
        key: Some(WrappedKey {
            encrypted_key: b64::encode(&wrapped.encrypted_data),
            header: b64::encode(wrapped.nonce.as_bytes()),
        }),
        cursor: 1,
        rows,
    })
}
