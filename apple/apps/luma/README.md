# Luma for iPhone · Phase 2A

An offline SwiftUI app for three **synthetic** entries. The demo has two
Google labels with different periods and a Steam code. Select an account to
show its code and countdown. Lock hides the code and removes the Rust handle.

## Build on macOS

Use a checkout of the complete fork, Xcode with the iOS SDK and Swift 6,
XcodeGen, and a Rust toolchain supporting edition 2024. From the repository
root on Apple silicon, run the following commands.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cd rust
cargo codegen native luma
cd ../apple/apps/luma
xcodegen generate
open Luma.xcodeproj
```

For an Intel simulator, add `x86_64-apple-ios`. Regenerate bindings after
changing the UniFFI interface. The Xcode pre-build script links the matching
Rust static library for the selected device or simulator. The generated
project and bindings are ignored by Git.

Run the Luma scheme on a Face ID iPhone with iOS 17 or later. For a device
build, choose a development team and an available bundle ID in Signing &
Capabilities. The default ID `app.luma.demo` is a development placeholder.
Use a passcode and enroll Face ID. No Ente sign-in or network connection is
needed to run the app.

## What stays on the device

- The app uses an isolated Keychain item in its own default access group.
  Only a missing item triggers local provisioning. This is the only intended
  persistent write. It contains disposable key material and an authenticated,
  encrypted fixture together, suitable only for this small public demo.
- Swift checks for Face ID. A blocking Security framework read from Rust
  enforces the current biometric enrollment and runs off the main actor.
  The item is passcode-required, device-only and non-synchronizing.
  First use also requires a protected read. A cancellation, unreadable item or
  storage error never grants access. A lost item can recreate only sample data.
- Rust opens an encrypted Phase 1 replica with a tokenless synthetic session.
  The loopback origin is an account namespace only. No request is made.
  The bridge exposes demo unlock, metadata lookup, one requested code with
  exclusive expiry, and lock. There is no account input, import, sync,
  clipboard, backup, editing or remote mutation.
- Swift clears displayed data when the vault locks. The inactive scene is
  covered, backgrounding cancels any pending unlock generation, and the
  protected-data notification locks the vault. Never use these public OTP
  vectors for a real service.

## Tests

From `rust/`, with [Museum prerequisites](../../../rust/crates/test-support/README.md)
available for the integration tests, run these checks.

```sh
cargo fmt -p luma-auth -p luma-native -p luma-uniffi -p codegen -- --check
cargo build --locked -p luma-uniffi
cargo clippy --locked -p luma-native -p luma-uniffi -p luma-auth --all-targets --features museum -- -D warnings
cargo test --locked -p ente-auth -p luma-auth -p luma-native -p luma-uniffi --features museum
```

The native Rust tests use a memory-backed device adapter. Non-iOS builds of
the exported login fail closed. Swift model tests use a fake implementation
of the generated protocol. To run them from this directory after generation,
boot an iPhone simulator and run the following command with its UDID.

```sh
xcodebuild test -project Luma.xcodeproj -scheme Luma \
  -destination "platform=iOS Simulator,id=$SIMULATOR_UDID"
```

### Device checks

1. Cancel the first unlock. Confirm no code or account appears. Retry with
   Face ID and check that only the selected code is shown.
2. Switch between the two Google accounts and Steam. Check the 60-second
   eight-digit, 30-second six-digit, and five-character displays through
   rollover.
3. Lock manually, then unlock and leave the app. Check that the app switcher
   hides the vault and that returning requires Face ID again.
4. Background during the Face ID prompt and verify a late result is ignored.
   Force quit, enable airplane mode and reopen. Confirm that Face ID still
   gates access and that the accounts work offline.

Simulator Face ID enrollment and matching are available under Features.
Verify Keychain protection and prompt behavior on a real device before
considering any non-demo use.
