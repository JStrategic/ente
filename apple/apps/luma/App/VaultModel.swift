import Foundation
import LocalAuthentication
import SwiftUI

// The Keychain read inside Rust presents the system prompt. This preflight
// restricts the UI to Face ID without asking for a second authentication.
private func openOnDevice() async throws -> any LumaLoginProtocol {
    try await Task.detached(priority: .userInitiated) {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              context.biometryType == .faceID else {
            throw LumaError.Unavailable
        }
        return try unlockLumaDemo()
    }.value
}

@MainActor
final class VaultModel: ObservableObject {
    @Published private(set) var busy = false
    @Published private(set) var message: String?
    @Published private(set) var entries: [LumaEntry] = []
    @Published private(set) var selected: LumaEntry?
    @Published private(set) var code: LumaCode?
    @Published private(set) var remaining: UInt64 = 0

    private var login: (any LumaLoginProtocol)?
    private var generation = UUID()
    private var lastTick: UInt64?
    private let open: @Sendable () async throws -> any LumaLoginProtocol

    init(open: @escaping @Sendable () async throws -> any LumaLoginProtocol = openOnDevice) {
        self.open = open
    }

    func unlock() async {
        guard !busy, login == nil else { return }
        message = nil
        busy = true
        let attempt = generation
        defer {
            if generation == attempt { busy = false }
        }
        do {
            let result = try await open()
            guard generation == attempt, !Task.isCancelled else {
                try? result.lock()
                return
            }
            login = result
            entries = try result.entries(query: "")
            guard let first = entries.first(where: { $0.period != nil }) else {
                throw LumaError.Invalid
            }
            select(first)
        } catch {
            guard generation == attempt else { return }
            lock()
            switch error {
            case LumaError.Authentication:
                message = "Face ID didn't unlock the vault. Try again."
            case LumaError.Unavailable:
                message = "Check that Face ID and a passcode are set up on this iPhone."
            default:
                message = "The sample vault could not be opened."
            }
        }
    }

    func select(_ entry: LumaEntry) {
        guard login != nil, entry.period != nil, entries.contains(entry) else { return }
        selected = entry
        code = nil
        tick()
    }

    func tick(at date: Date = Date()) {
        guard let login, let selected else { return }
        let now = UInt64(max(0, date.timeIntervalSince1970))
        do {
            if code == nil || now >= (code?.validUntil ?? 0) || now < (lastTick ?? 0) {
                code = try login.code(id: selected.id, unixSeconds: now)
            }
            guard let code, code.validUntil > now else { throw LumaError.Invalid }
            remaining = code.validUntil - now
            lastTick = now
        } catch {
            lock()
            message = "The code is unavailable. Unlock to try again."
        }
    }

    func sceneChanged(_ phase: ScenePhase) {
        // The Face ID sheet itself can make the scene inactive.
        if phase == .background || (phase == .inactive && !busy) {
            lock()
        }
    }

    func lock() {
        generation = UUID()
        busy = false
        selected = nil
        entries = []
        code = nil
        remaining = 0
        lastTick = nil
        try? login?.lock()
        login = nil
    }
}

extension LumaEntry {
    var period: UInt64? {
        switch kind {
        case .totp(_, let seconds): UInt64(seconds)
        case .steam: 30
        case .unsupportedHotp, .malformed: nil
        }
    }
}
