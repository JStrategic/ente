# luma-auth

Read-only Ente Auth replica for Luma. The account layer owns login, selection,
session credentials and revocation. The only network operations in this crate
are Ente's Auth key and entity diff reads.

## Using the Rust API

Share one `Vault::new(storage)` for the selected login store. Use the session and
credential revision from the same `LoginStore::session(login_id)` result.

```rust,ignore
let handle = vault.unlock(&opened.session, opened.revision)?;
let cached = vault.state(&handle)?;
let refreshed = vault.refresh(&handle, &opened.session, opened.revision).await;
let all = vault.list(&handle)?;
let matches = vault.search(&handle, "google work")?;
let visible = vault.codes(&handle, &requested_ids, unix_seconds)?;
vault.lock()?;
```

- Unlock reads local storage only. A new unlock supersedes the old handle.
  `NoSnapshot` means no completed sync. `MissingKey` means the server returned
  no Auth key. `Ready` carries the complete cursor, including for an empty vault.
- Handle the refresh result before displaying data. An outage preserves the
  last publication. A plain 401 returns `Unauthorized`. Only a 401 with
  `AUTH_TOKEN_INVALID` invalidates the current revision as revoked. Reauthenticate
  through the account layer. A mid-refresh key change requires a new refresh.
- Search matches every word across issuer, account and tags. Pinned items come
  first. Use entity UUIDs for identity, even when labels match. Trash is hidden.
  Malformed and unsupported HOTP rows have distinct states. Request only
  supported IDs. A failed batch returns no codes. Preserve leading zeroes and
  use the exclusive Unix-second expiry. Steam values have five characters.
- Lock drops decoded state and invalidates handles. Clear any returned display
  values in the UI at the same time. Use `logout(&handle)` for local removal
  while unlocked. Account removal while locked belongs to the consumer, which
  must also delete that account's cache. No remote logout is performed.

## Consumer contract

Implement `Storage::with_current` under the same guard used to change login
selection and credential revisions. Check the normalized server, user ID,
active login and revision before running the callback. Hold the guard until
it returns. Serialize account changes with these operations and call `lock` on
selection changes outside the guard. Never call back into the vault under it.
Use a single writer per cache. Run blocking storage work off the UI thread.

Implement `Cache` in Rust with a consumer-owned schema. Authenticate and encrypt
the complete `Replica` at rest, including its account binding and cursor.
Replace it atomically or leave the previous publication intact. Reject
corruption. Persist login invalidation even across restarts. On revocation
pause the affected revision. On logout forget the login and remove its cache.
The file adapter in `tests/flow/support.rs` simulates the login store in memory
and reopens an encrypted file with a separately held test device key.

Refreshes are serialized. Each uses a private encrypted candidate. A changed
wrapped key resets the candidate to cursor zero. A terminal page may be empty.
The key is checked again after paging and the handle and revision are checked
at publication. Only a successful commit replaces the visible view. The
current implementation holds a vault-sized candidate and view in memory.
No plaintext search index is persisted.

## Verification

From `rust/`, use a Rust 2024 toolchain and allow loopback connections.

```sh
cargo fmt -p luma-auth -- --check
cargo build --locked -p luma-auth
cargo clippy --locked -p luma-auth --all-targets --features museum -- -D warnings
cargo test --locked -p ente-auth -p luma-auth
cargo test --locked -p ente-auth --features museum --test sync
cargo test --locked -p luma-auth --features museum
git diff --check
```

The default tests use synthetic loopback responses. The Museum feature adds
a real local integration test. Follow [test-support](../test-support/README.md)
as a non-root user with Go on PATH and storage for the PostgreSQL cache.
The fixture uses the existing Auth package identity. Database triggers count
writes to both Auth tables around client operations. Production compatibility
with a separate client identity and passkey redirect remains unverified.

## Client boundary

For iPhone, adapt the opaque login pattern in
[Space](../../bindings/uniffi/space/src/lib.rs) in a future thin
`bindings/uniffi/luma` bridge. Keep sessions, keys, URIs and replicas in Rust.
Expose handles, state, sanitized errors, metadata and requested codes only.
SwiftUI owns the iPhone pinned cards, compact rows and bottom search, and the
macOS sidebar and focused code. Linux can consume Rust directly from Iced
with a keyboard launcher, masked unselected rows and Matugen palettes for KDE
and Hyprland. Design E retains periwinkle `#ADB8FF`, ice blue `#BCDFFF` and
custom, light, dark and OLED themes. This crate has no UI or clipboard code.
