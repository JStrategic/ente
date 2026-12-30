use std::sync::Arc;

use ente_auth::code::Code;
use ente_core::{crypto::Key, http::Auth};
use ente_test_support::{Museum, TestResult, account_fixture::create_account_for_app};
use luma_auth::{Error, ItemKind, State, Vault};
use serde_json::json;
use uuid::Uuid;

use super::support::{Store, encrypt, wrap};

const APP: &str = "io.ente.auth";
const WORK: &str =
    "otpauth://totp/Google:work?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60";
const HOME: &str = "otpauth://totp/Google:home?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256";
const STEAM: &str = "otpauth://steam/player?secret=JBSWY3DPEHPK3PXP";
const ROLLOVER: u64 = 2_222_222_220;

fn writes(museum: &Museum) -> TestResult<usize> {
    Ok(museum
        .query_sql("SELECT count(*) FROM fixture_writes")?
        .parse()?)
}

#[test]
fn read_only_museum_then_restart_offline() -> TestResult {
    let root = tempfile::tempdir()?;
    let device_key = Arc::new(Key::generate());
    let revision = Uuid::new_v4();
    let mut restart = None;
    Museum::run(|museum| {
        // Count statements, including writes that would affect zero rows.
        museum.execute_sql(
            "
            CREATE TABLE fixture_writes (operation text);
            CREATE FUNCTION audit_auth() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN INSERT INTO fixture_writes VALUES (TG_OP); RETURN NULL; END $$;
            CREATE TRIGGER audit_key AFTER INSERT OR UPDATE OR DELETE ON authenticator_key
              FOR EACH STATEMENT EXECUTE FUNCTION audit_auth();
            CREATE TRIGGER audit_entity AFTER INSERT OR UPDATE OR DELETE ON authenticator_entity
              FOR EACH STATEMENT EXECUTE FUNCTION audit_auth();
        ",
        )?;
        tokio::runtime::Runtime::new()?.block_on(async {
            let endpoint = museum.endpoint();
            assert!(endpoint.starts_with("http://127.0.0.1:"));
            let account = create_account_for_app(endpoint, "luma-fixture", APP).await?;
            let expired = account.session_for_app(endpoint, APP, "expired-fixture")?;
            expired.api.set_auth(Some(Auth::User("expired".into())));
            let invalid_dir = tempfile::tempdir()?;
            let stale = Uuid::new_v4();
            let invalid = Vault::new(Store::new(invalid_dir.path(), Arc::new(Key::generate()), &expired, stale));
            let old = invalid.unlock(&expired, stale)?;
            assert_eq!(invalid.refresh(&old, &expired, stale).await, Err(Error::Revoked));
            assert!(matches!(invalid.unlock(&expired, stale), Err(Error::InvalidSession)));

            let driver = account.session_for_app(endpoint, APP, "fixture")?;
            let session = account.session_for_app(endpoint, APP, "luma-test")?;
            let store = Store::new(root.path(), device_key.clone(), &session, revision);
            let vault = Vault::new(store.clone());
            let handle = vault.unlock(&session, revision)?;
            assert_eq!(vault.state(&handle)?, State::NoSnapshot);
            assert_eq!(vault.refresh(&handle, &session, revision).await?, State::MissingKey);
            assert_eq!(writes(museum)?, 0);

            let key = Key::generate();
            ente_auth::create_key(&driver, &wrap(&driver, &key)).await?;
            let fixtures = [
                json!({"rawData": WORK, "display": {"pinned": true, "tags": ["Blue team"], "note": "private"}}),
                json!(HOME), json!(STEAM),
                json!({"rawData": HOME, "display": {"trashed":true}}),
                json!("otpauth://hotp/Bank:test?secret=MY&counter=1"),
                json!("otpauth://totp/Bad?secret=!"),
                json!({"invalid":true}),
            ];
            let mut ids = Vec::new();
            for fixture in fixtures {
                let (data, header) = encrypt(&key, &fixture);
                ids.push(ente_auth::create_entity(&driver, &data, &header).await?);
            }
            let [work, home, steam, trash, hotp, bad, broken] = ids[..] else {
                return Err("incomplete fixture".into());
            };
            // Migration 52 also updates the key timestamp for each entity write.
            let seeded = writes(museum)?;
            assert!(seeded >= 8);
            let first = vault.refresh(&handle, &session, revision).await?;
            assert_eq!(first, store.state());
            let items = vault.list(&handle)?;
            assert_eq!(items.len(), 6);
            assert!(items[0].id == work && items[0].pinned && items[0].tags == ["Blue team"]);
            assert_eq!(items[0].kind, ItemKind::Totp { digits: 8, period: 60 });
            assert_eq!(vault.search(&handle, "GOOGLE")?.len(), 2);
            assert_eq!(vault.search(&handle, "google Blue")?[0].id, work);
            assert!(vault.search(&handle, "private")?.is_empty());
            assert!(items.iter().any(|i| i.id == steam && i.kind == ItemKind::Steam));
            assert!(items.iter().any(|i| i.id == hotp && i.kind == ItemKind::UnsupportedHotp));
            assert_eq!(items.iter().filter(|i| i.kind == ItemKind::Malformed).count(), 2);
            for (id, error) in [(trash, Error::UnknownId), (hotp, Error::UnsupportedHotp),
                (bad, Error::Malformed), (broken, Error::Malformed)] {
                assert!(vault.codes(&handle, &[id], 0).is_err_and(|e| e == error));
            }
            for time in [ROLLOVER - 1, ROLLOVER] {
                let codes = vault.codes(&handle, &[home, steam, work], time)?;
                assert_eq!(codes.len(), 3);
                for (code, (id, uri)) in codes.iter().zip([(home, HOME), (steam, STEAM), (work, WORK)]) {
                    let (value, expiry) = Code::from_uri(uri)?.generate(time)?;
                    assert!(code.id == id && *code.value == value && code.valid_until == expiry);
                }
                assert_eq!(codes[1].value.len(), 5);
                if time < ROLLOVER {
                    assert!(codes[2].value.starts_with('0'));
                }
            }
            assert_eq!(writes(museum)?, seeded);

            let (data, header) = encrypt(&key, &json!(HOME.replace("home", "edited")));
            ente_auth::update_entity(&driver, home, &data, &header).await?;
            ente_auth::delete_entity(&driver, broken).await?;
            let edited = writes(museum)?;
            assert!(edited >= seeded + 2);
            let second = vault.refresh(&handle, &session, revision).await?;
            assert_ne!(first, second);
            assert_eq!(second, store.state());
            assert_eq!(vault.search(&handle, "edited")?[0].id, home);
            assert!(!vault.list(&handle)?.iter().any(|item| item.id == broken));
            vault.lock()?;
            assert!(matches!(vault.codes(&handle, &[work], 0), Err(Error::Locked)));
            assert_eq!(writes(museum)?, edited);
            restart = Some((session, work, second));
            Ok(())
        })
    })?;

    // Museum and its temporary database have been shut down. Reconstruct the
    // adapter and vault with only the local files, device key and saved login.
    let (session, work, last) = restart.ok_or("missing offline fixture")?;
    session.api.set_auth(None);
    let store = Store::new(root.path(), device_key, &session, revision);
    let vault = Vault::new(store.clone());
    let handle = vault.unlock(&session, revision)?;
    assert_eq!(vault.state(&handle)?, last);
    assert_eq!(vault.list(&handle)?.len(), 5);
    assert_eq!(vault.search(&handle, "blue")?[0].id, work);
    let codes = vault.codes(&handle, &[work], ROLLOVER - 1)?;
    assert!(codes.len() == 1 && *codes[0].value == Code::from_uri(WORK)?.generate(ROLLOVER - 1)?.0);
    vault.logout(&handle)?;
    assert_eq!(store.state(), State::NoSnapshot);
    assert!(matches!(vault.list(&handle), Err(Error::Locked)));
    Ok(())
}
