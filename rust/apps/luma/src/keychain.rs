use ente_core::crypto::SecretVec;
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    passwords::{self, AccessControlOptions, PasswordOptions},
};
use security_framework_sys::base::{errSecAuthFailed, errSecItemNotFound};

use super::{Device, Keychain, UnlockError};

// errSecUserCanceled in SecBase.h, absent from security-framework-sys.
const USER_CANCELLED: i32 = -128;

fn options() -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password("app.luma.demo", "synthetic-v1");
    options.set_access_synchronized(Some(false));
    options
}

impl Device for Keychain {
    fn read(&self) -> Result<Option<SecretVec>, UnlockError> {
        match passwords::generic_password(options()) {
            Ok(bytes) => Ok(Some(bytes.into())),
            Err(e) if e.code() == errSecItemNotFound => Ok(None),
            Err(e) if e.code() == errSecAuthFailed || e.code() == USER_CANCELLED => {
                Err(UnlockError::Authentication)
            }
            Err(_) => Err(UnlockError::Unavailable),
        }
    }

    fn install(&self, bytes: &[u8]) -> Result<(), UnlockError> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
            AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
        )
        .map_err(|_| UnlockError::Unavailable)?;
        let mut options = options();
        options.set_access_control(access);
        passwords::set_generic_password_options(bytes, options)
            .map_err(|_| UnlockError::Unavailable)
    }
}
