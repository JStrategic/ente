use std::cell::RefCell;

use super::*;

#[derive(Default)]
struct TestDevice {
    item: RefCell<Option<SecretVec>>,
    denied: Cell<bool>,
    writes: Cell<usize>,
}

impl Device for TestDevice {
    fn read(&self) -> Result<Option<SecretVec>, UnlockError> {
        let item = self.item.borrow();
        if item.is_some() && self.denied.get() {
            return Err(UnlockError::Authentication);
        }
        Ok(item.as_ref().map(|bytes| bytes.to_vec().into()))
    }

    fn install(&self, bytes: &[u8]) -> Result<(), UnlockError> {
        assert!(self.item.borrow().is_none());
        self.writes.set(self.writes.get() + 1);
        *self.item.borrow_mut() = Some(bytes.to_vec().into());
        Ok(())
    }
}

#[test]
fn first_use_and_restart_require_a_protected_read() {
    let phone = TestDevice::default();
    phone.denied.set(true);
    assert!(matches!(
        Login::open(&phone),
        Err(UnlockError::Authentication)
    ));
    let item = phone.item.borrow();
    let bytes = item.as_ref().unwrap();
    assert!(bytes.len() < 4096);
    for marker in ["otpauth", "secret=", "example.org", "Google", "GEZDGNBV"] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|part| part == marker.as_bytes())
        );
    }
    drop(item);

    phone.denied.set(false);
    let login = Login::open(&phone).unwrap();
    assert_eq!(login.entries("").unwrap().len(), 3);
    assert_eq!(login.entries("google").unwrap().len(), 2);
    let work = login.entries("Google work").unwrap().remove(0);
    assert!(work.pinned && work.account == "alex@example.org");
    let reference = ente_auth::code::Code::from_uri(
        "otpauth://totp/Google:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60",
    )
    .unwrap();
    for time in [2_222_222_219, 2_222_222_220] {
        let code = login.code(work.id, time).unwrap();
        let (expected, expiry) = reference.generate(time).unwrap();
        assert!(code.value.as_ref() == expected && code.valid_until == expiry);
    }
    let steam = login.entries("Steam").unwrap().remove(0);
    assert_eq!(login.code(steam.id, 59).unwrap().value.len(), 5);
    assert!(matches!(login.code(Uuid::nil(), 0), Err(Error::UnknownId)));
    login.lock().unwrap();
    assert!(matches!(login.entries(""), Err(Error::Locked)));
    assert!(matches!(login.code(work.id, 0), Err(Error::Locked)));

    phone.denied.set(true);
    assert!(matches!(
        Login::open(&phone),
        Err(UnlockError::Authentication)
    ));
    phone.denied.set(false);
    let restarted = Login::open(&phone).unwrap();
    let code = restarted.code(work.id, 2_222_222_219).unwrap();
    assert!(code.value.starts_with('0') && code.valid_until == 2_222_222_220);
    assert_eq!(phone.writes.get(), 1);
    assert!(matches!(login.entries(""), Err(Error::Locked)));
}

#[test]
fn corruption_fails_closed_without_reprovisioning() {
    let phone = TestDevice::default();
    Login::open(&phone).unwrap().lock().unwrap();
    phone.item.borrow_mut().as_mut().unwrap()[Key::BYTES + 1] ^= 1;
    assert!(matches!(Login::open(&phone), Err(UnlockError::Invalid)));
    *phone.item.borrow_mut() = Some(vec![0; 5].into());
    assert!(matches!(Login::open(&phone), Err(UnlockError::Invalid)));
    assert_eq!(phone.writes.get(), 1);
}

#[test]
fn no_install_after_storage_error() {
    struct Broken;
    impl Device for Broken {
        fn read(&self) -> Result<Option<SecretVec>, UnlockError> {
            Err(UnlockError::Unavailable)
        }
        fn install(&self, _: &[u8]) -> Result<(), UnlockError> {
            panic!("write following an unsuccessful read")
        }
    }
    assert!(matches!(
        Login::open(&Broken),
        Err(UnlockError::Unavailable)
    ));
}
