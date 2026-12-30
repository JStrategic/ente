#![cfg(test)]

#[cfg(feature = "museum")]
mod museum;
mod support;

use std::{fs, sync::Arc};

use ente_core::{
    Session,
    crypto::{Key, SecretKey},
    http::ApiConfig,
};
use luma_auth::{Error, Handle, State, Vault};
use mockito::{Matcher, Server, ServerGuard};
use serde_json::{Value, json};
use support::{Store, encrypt, wrap};
use tempfile::TempDir;
use uuid::Uuid;

const KEY: &str = "/authenticator/key";
const DIFF: &str = "/authenticator/entity/diff";
const ID: Uuid = Uuid::from_u128(1);
const OTHER: Uuid = Uuid::from_u128(2);

fn session(origin: &str, user: i64) -> Session {
    assert!(origin.starts_with("http://127.0.0.1:"));
    Session::new(
        ApiConfig::new(origin.into()),
        user,
        Key::generate(),
        Key::generate(),
        SecretKey::generate(),
        None,
    )
    .unwrap()
}

fn row(key: &Key, id: Uuid, label: &str, stamp: i64) -> Value {
    let (data, header) = encrypt(
        key,
        &json!(format!(
            "otpauth://totp/Example:{label}?secret=JBSWY3DPEHPK3PXP"
        )),
    );
    json!({"id":id, "createdAt":1,"updatedAt":stamp,"isDeleted":false,
        "encryptedData":data,"header":header})
}

fn deleted(id: Uuid, stamp: i64) -> Value {
    json!({"id":id,"createdAt":1,"updatedAt":stamp,"isDeleted":true})
}

fn since(cursor: i64) -> Matcher {
    Matcher::UrlEncoded("sinceTime".into(), cursor.to_string())
}

struct Fixture {
    _root: TempDir,
    server: ServerGuard,
    session: Session,
    revision: Uuid,
    key: Key,
    store: Store,
    vault: Arc<Vault<Store>>,
    handle: Handle,
}

impl Fixture {
    async fn new() -> Self {
        let server = Server::new_async().await;
        let session = session(&server.url(), 1);
        let root = tempfile::tempdir().unwrap();
        let revision = Uuid::new_v4();
        let store = Store::new(root.path(), Arc::new(Key::generate()), &session, revision);
        let vault = Arc::new(Vault::new(store.clone()));
        let handle = vault.unlock(&session, revision).unwrap();
        Self {
            _root: root,
            server,
            session,
            revision,
            key: Key::generate(),
            store,
            vault,
            handle,
        }
    }

    async fn refresh(&self) -> luma_auth::Result<State> {
        self.vault
            .refresh(&self.handle, &self.session, self.revision)
            .await
    }

    async fn key_response(&mut self) -> mockito::Mock {
        self.server
            .mock("GET", KEY)
            .with_body(serde_json::to_vec(&wrap(&self.session, &self.key)).unwrap())
            .expect_at_least(1)
            .create_async()
            .await
    }

    async fn page(&mut self, cursor: i64, rows: Vec<Value>) -> mockito::Mock {
        self.server
            .mock("GET", DIFF)
            .match_query(since(cursor))
            .with_body(json!({"diff":rows}).to_string())
            .create_async()
            .await
    }

    async fn seed(&mut self) -> mockito::Mock {
        let key = self.key_response().await;
        let page = self.page(0, vec![row(&self.key, ID, "original", 10)]).await;
        self.refresh().await.unwrap();
        page.remove_async().await;
        self.check(10, ID, "original");
        key
    }

    fn check(&self, cursor: i64, id: Uuid, label: &str) {
        assert_eq!(self.store.state(), State::Ready { cursor });
        assert_eq!(self.vault.state(&self.handle).unwrap(), self.store.state());
        let items = self.vault.list(&self.handle).unwrap();
        assert!(items.len() == 1 && items[0].id == id && items[0].account == label);
    }
}

#[tokio::test]
async fn paging_is_atomic_on_last_page_cursor_and_commit_failures() {
    let mut f = Fixture::new().await;
    let _key = f.seed().await;
    let before = fs::read(f.store.0.lock().unwrap().path()).unwrap();
    let mut rows = vec![deleted(ID, 11)];
    rows.extend((1..ente_auth::PAGE_SIZE).map(|i| deleted(Uuid::from_u128(i as u128 + 10), 11)));
    let _full = f.page(10, rows).await;

    let failure = f
        .server
        .mock("GET", DIFF)
        .match_query(since(11))
        .with_status(400)
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Err(Error::InvalidResponse));
    assert!(failure.matched());
    f.check(10, ID, "original");
    failure.remove_async().await;

    let repeated = f.page(11, vec![deleted(OTHER, 11)]).await;
    assert_eq!(f.refresh().await, Err(Error::InvalidDiff));
    f.check(10, ID, "original");
    repeated.remove_async().await;

    let _last = f
        .page(11, vec![row(&f.key, OTHER, "replacement", 12)])
        .await;
    f.store.0.lock().unwrap().fail_commit = true;
    assert_eq!(f.refresh().await, Err(Error::Storage));
    f.check(10, ID, "original");
    assert!(before == fs::read(f.store.0.lock().unwrap().path()).unwrap());

    f.vault.lock().unwrap();
    f.handle = f.vault.unlock(&f.session, f.revision).unwrap();
    f.check(10, ID, "original");
    f.store.0.lock().unwrap().fail_commit = false;
    f.refresh().await.unwrap();
    f.check(12, OTHER, "replacement");
}

#[tokio::test]
async fn key_changes_rebuild_from_zero_and_missing_key_is_explicit() {
    let mut f = Fixture::new().await;
    f.seed().await.remove_async().await;
    let bad = f
        .server
        .mock("GET", KEY)
        .with_body(r#"{"encryptedKey":"bad","header":"bad"}"#)
        .create_async()
        .await;
    let empty = f.page(0, vec![]).await;
    assert_eq!(f.refresh().await, Err(Error::InvalidKey));
    f.check(10, ID, "original");
    bad.remove_async().await;
    empty.remove_async().await;

    f.key = Key::generate();
    let changed = f.key_response().await;
    let rebuild = f.page(0, vec![row(&f.key, OTHER, "rotated", 3)]).await;
    f.store.0.lock().unwrap().fail_commit = true;
    assert_eq!(f.refresh().await, Err(Error::Storage));
    f.check(10, ID, "original");
    f.store.0.lock().unwrap().fail_commit = false;
    f.refresh().await.unwrap();
    f.check(3, OTHER, "rotated");
    changed.remove_async().await;
    rebuild.remove_async().await;
    let _missing = f
        .server
        .mock("GET", KEY)
        .with_status(404)
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Ok(State::MissingKey));
    assert_eq!(f.store.state(), State::MissingKey);
    assert!(f.vault.list(&f.handle).unwrap().is_empty());
}

#[tokio::test]
async fn rotation_mid_page_discards_candidate() {
    let mut f = Fixture::new().await;
    f.seed().await.remove_async().await;
    let _first = f
        .server
        .mock("GET", KEY)
        .with_body(serde_json::to_vec(&wrap(&f.session, &f.key)).unwrap())
        .create_async()
        .await;
    let _second = f.key_response().await;
    let _page = f.page(0, vec![deleted(ID, 12)]).await;
    assert_eq!(f.refresh().await, Err(Error::KeyChanged));
    f.check(10, ID, "original");
}

#[tokio::test]
async fn stale_revision_at_publication_cannot_commit_or_read() {
    let mut f = Fixture::new().await;
    let wrapped = wrap(&f.session, &f.key);
    let store = f.store.clone();
    let body = serde_json::to_vec(&wrapped).unwrap();
    let _first = f
        .server
        .mock("GET", KEY)
        .with_body(body.clone())
        .create_async()
        .await;
    let _last = f
        .server
        .mock("GET", KEY)
        .with_body_from_request(move |_| {
            store.0.lock().unwrap().revision = Some(Uuid::new_v4());
            body.clone()
        })
        .create_async()
        .await;
    let _page = f.page(0, vec![row(&f.key, ID, "stale", 1)]).await;
    assert_eq!(f.refresh().await, Err(Error::InvalidSession));
    assert_eq!(f.store.state(), State::NoSnapshot);
    assert_eq!(f.vault.state(&f.handle), Err(Error::Locked));
}

#[tokio::test]
async fn lock_then_reunlock_during_refresh_invalidates_original_handle() {
    let mut f = Fixture::new().await;
    let _key = f.seed().await;
    let vault = f.vault.clone();
    let _page = f
        .server
        .mock("GET", DIFF)
        .match_query(since(10))
        .with_body_from_request(move |_| {
            vault.lock().unwrap();
            json!({"diff":[deleted(ID, 11)]}).to_string().into_bytes()
        })
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Err(Error::Locked));
    let fresh = f.vault.unlock(&f.session, f.revision).unwrap();
    assert_eq!(f.vault.state(&f.handle), Err(Error::Locked));
    f.handle = fresh;
    f.check(10, ID, "original");
    assert!(matches!(
        f.vault.codes(&f.handle, &[ID], u64::MAX),
        Err(Error::InvalidTime)
    ));
}

#[tokio::test]
async fn isolation_checks_both_server_and_user_even_if_files_are_swapped() {
    let mut f = Fixture::new().await;
    let _key = f.seed().await;
    let path = f.store.0.lock().unwrap().path();
    for other in [
        session(&f.server.url(), 2),
        session("http://127.0.0.1:1", 1),
    ] {
        let rev = Uuid::new_v4();
        f.store.select(&other, rev);
        assert!(matches!(
            f.vault.list(&f.handle),
            Err(Error::InvalidSession)
        ));
        let handle = f.vault.unlock(&other, rev).unwrap();
        assert_eq!(f.vault.state(&handle), Ok(State::NoSnapshot));
        fs::copy(&path, f.store.0.lock().unwrap().path()).unwrap();
        assert!(matches!(f.vault.unlock(&other, rev), Err(Error::Storage)));
        f.store.select(&f.session, f.revision);
        f.handle = f.vault.unlock(&f.session, f.revision).unwrap();
        f.check(10, ID, "original");
    }
    f.vault.logout(&f.handle).unwrap();
    assert!(!path.exists());
    assert!(matches!(
        f.vault.unlock(&f.session, f.revision),
        Err(Error::InvalidSession)
    ));
}

#[tokio::test]
async fn only_confirmed_revocation_pauses_the_login() {
    let mut f = Fixture::new().await;
    f.seed().await.remove_async().await;
    let rejected = f
        .server
        .mock("GET", KEY)
        .with_status(401)
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Err(Error::Unauthorized));
    f.check(10, ID, "original");
    rejected.remove_async().await;
    let _revoked = f
        .server
        .mock("GET", KEY)
        .with_status(401)
        .with_body(r#"{"code":"AUTH_TOKEN_INVALID"}"#)
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Err(Error::Revoked));
    assert_eq!(f.vault.state(&f.handle), Err(Error::Locked));
    assert!(matches!(
        f.vault.unlock(&f.session, f.revision),
        Err(Error::InvalidSession)
    ));
}

#[tokio::test]
async fn outage_retains_offline_generation() {
    let mut f = Fixture::new().await;
    f.seed().await.remove_async().await;
    let _outage = f
        .server
        .mock("GET", KEY)
        .with_status(503)
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Err(Error::Unavailable));
    f.check(10, ID, "original");
    assert_eq!(
        f.vault.codes(&f.handle, &[ID], 59).unwrap()[0].valid_until,
        60
    );
}

#[tokio::test]
async fn concurrent_refreshes_start_from_the_last_publication() {
    let mut f = Fixture::new().await;
    let _key = f.seed().await;
    let first = f.page(10, vec![row(&f.key, ID, "first", 11)]).await;
    let second = f.page(11, vec![row(&f.key, ID, "second", 12)]).await;
    let (a, b) = tokio::join!(biased; f.refresh(), f.refresh());
    assert_eq!(a, Ok(State::Ready { cursor: 11 }));
    assert_eq!(b, Ok(State::Ready { cursor: 12 }));
    assert!(first.matched() && second.matched());
    f.check(12, ID, "second");
}

#[tokio::test]
async fn logout_during_refresh_cannot_recreate_the_cache() {
    let mut f = Fixture::new().await;
    let _key = f.seed().await;
    let vault = f.vault.clone();
    let handle = Arc::new(f.handle);
    let old = handle.clone();
    let _page = f
        .server
        .mock("GET", DIFF)
        .match_query(since(10))
        .with_body_from_request(move |_| {
            vault.logout(&old).unwrap();
            json!({"diff":[deleted(ID, 11)]}).to_string().into_bytes()
        })
        .create_async()
        .await;
    let result = f.vault.refresh(&handle, &f.session, f.revision).await;
    assert_eq!(result, Err(Error::Locked));
    assert_eq!(f.store.state(), State::NoSnapshot);
    assert_eq!(f.vault.state(&handle), Err(Error::Locked));
}

#[tokio::test]
async fn switching_accounts_during_refresh_drops_the_response() {
    let mut f = Fixture::new().await;
    let _key = f.seed().await;
    let other = session(&f.server.url(), 2);
    let store = f.store.clone();
    let vault = f.vault.clone();
    let _page = f
        .server
        .mock("GET", DIFF)
        .match_query(since(10))
        .with_body_from_request(move |_| {
            let revision = Uuid::new_v4();
            store.select(&other, revision);
            let new = vault.unlock(&other, revision).unwrap();
            assert_eq!(vault.state(&new), Ok(State::NoSnapshot));
            json!({"diff":[deleted(ID, 11)]}).to_string().into_bytes()
        })
        .create_async()
        .await;
    assert_eq!(f.refresh().await, Err(Error::Locked));
    assert_eq!(f.store.state(), State::NoSnapshot);
    f.store.select(&f.session, f.revision);
    f.handle = f.vault.unlock(&f.session, f.revision).unwrap();
    f.check(10, ID, "original");
}
