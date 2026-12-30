//! Display-only bridge. The device, session and replica never cross the ABI.
uniffi::setup_scaffolding!("luma");

use std::sync::Arc;

use luma_auth::ItemKind;
use luma_native::{Login, UnlockError};
use uuid::Uuid;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum LumaError {
    #[error("authentication required")]
    Authentication,
    #[error("secure storage unavailable")]
    Unavailable,
    #[error("invalid demo data")]
    Invalid,
    #[error("vault locked")]
    Locked,
}

impl From<UnlockError> for LumaError {
    fn from(error: UnlockError) -> Self {
        match error {
            UnlockError::Authentication => Self::Authentication,
            UnlockError::Unavailable => Self::Unavailable,
            UnlockError::Invalid => Self::Invalid,
        }
    }
}

impl From<luma_auth::Error> for LumaError {
    fn from(error: luma_auth::Error) -> Self {
        match error {
            luma_auth::Error::Locked | luma_auth::Error::InvalidSession => Self::Locked,
            _ => Self::Invalid,
        }
    }
}

#[derive(uniffi::Record)]
pub struct LumaEntry {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub pinned: bool,
    pub tags: Vec<String>,
    pub kind: LumaKind,
}

#[derive(uniffi::Enum)]
pub enum LumaKind {
    Totp { digits: u32, period: u32 },
    Steam,
    UnsupportedHotp,
    Malformed,
}

impl From<luma_auth::Item> for LumaEntry {
    fn from(item: luma_auth::Item) -> Self {
        Self {
            id: item.id.to_string(),
            issuer: item.issuer,
            account: item.account,
            pinned: item.pinned,
            tags: item.tags,
            kind: match item.kind {
                ItemKind::Totp { digits, period } => LumaKind::Totp { digits, period },
                ItemKind::Steam => LumaKind::Steam,
                ItemKind::UnsupportedHotp => LumaKind::UnsupportedHotp,
                ItemKind::Malformed => LumaKind::Malformed,
            },
        }
    }
}

#[derive(uniffi::Record)]
pub struct LumaCode {
    pub value: String,
    pub valid_until: u64,
}

#[derive(uniffi::Object)]
pub struct LumaLogin(Login);

#[uniffi::export]
pub fn unlock_luma_demo() -> Result<Arc<LumaLogin>, LumaError> {
    Ok(Arc::new(LumaLogin(Login::unlock_demo()?)))
}

#[uniffi::export]
impl LumaLogin {
    pub fn entries(&self, query: String) -> Result<Vec<LumaEntry>, LumaError> {
        Ok(self
            .0
            .entries(&query)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn code(&self, id: String, unix_seconds: u64) -> Result<LumaCode, LumaError> {
        let id = Uuid::parse_str(&id).map_err(|_| LumaError::Invalid)?;
        let code = self.0.code(id, unix_seconds)?;
        Ok(LumaCode {
            value: code.value.into_string(),
            valid_until: code.valid_until,
        })
    }

    pub fn lock(&self) -> Result<(), LumaError> {
        Ok(self.0.lock()?)
    }
}

#[cfg(all(test, not(target_os = "ios")))]
#[test]
fn non_apple_hosts_have_no_fallback_login() {
    assert!(matches!(unlock_luma_demo(), Err(LumaError::Unavailable)));
}
