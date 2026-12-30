import SwiftUI
import XCTest
@testable import Luma

private final class SampleLogin: LumaLoginProtocol, @unchecked Sendable {
    private let mutex = NSLock()
    private var locked = false
    private var requests: [String] = []

    var isLocked: Bool { mutex.withLock { locked } }
    var requestedIDs: [String] { mutex.withLock { requests } }

    func entries(query: String) throws -> [LumaEntry] {
        guard !isLocked else { throw LumaError.Locked }
        return [
            LumaEntry(id: "one", issuer: "Sample", account: "work", pinned: true,
                      tags: [], kind: .totp(digits: 6, period: 30)),
            LumaEntry(id: "two", issuer: "Sample", account: "home", pinned: false,
                      tags: [], kind: .steam),
        ]
    }

    func code(id: String, unixSeconds: UInt64) throws -> LumaCode {
        try mutex.withLock {
            guard !locked else { throw LumaError.Locked }
            requests.append(id)
            return LumaCode(value: id == "one" ? "012345" : "ABCDE",
                            validUntil: unixSeconds - unixSeconds % 30 + 30)
        }
    }

    func lock() throws {
        mutex.withLock { locked = true }
    }
}

final class VaultModelTests: XCTestCase {
    @MainActor
    func testOnlySelectedCodeIsRequestedAndInactivityClearsEverything() async throws {
        let login = SampleLogin()
        let model = VaultModel { login }
        await model.unlock()
        XCTAssertEqual(login.requestedIDs, ["one"])
        XCTAssertEqual(model.code?.value, "012345")
        let expiry = try XCTUnwrap(model.code?.validUntil)
        model.tick(at: Date(timeIntervalSince1970: Double(expiry - 1)))
        XCTAssertEqual(model.remaining, 1)
        XCTAssertEqual(login.requestedIDs, ["one"])
        model.tick(at: Date(timeIntervalSince1970: Double(expiry)))
        XCTAssertEqual(model.remaining, 30)
        XCTAssertEqual(login.requestedIDs, ["one", "one"])
        model.select(try XCTUnwrap(model.entries.last))
        XCTAssertEqual(model.code?.value, "ABCDE")
        XCTAssertEqual(login.requestedIDs.last, "two")
        model.sceneChanged(.inactive)
        XCTAssertTrue(login.isLocked)
        XCTAssertTrue(model.entries.isEmpty)
        XCTAssertNil(model.code)
        XCTAssertNil(model.selected)
        XCTAssertEqual(model.remaining, 0)
    }

    @MainActor
    func testBackgroundDuringPromptDiscardsLateResult() async {
        let login = SampleLogin()
        let (stream, continuation) = AsyncStream<SampleLogin>.makeStream()
        let model = VaultModel {
            for await result in stream { return result }
            throw LumaError.Authentication
        }
        let task = Task { await model.unlock() }
        while !model.busy { await Task.yield() }
        model.sceneChanged(.inactive)
        XCTAssertTrue(model.busy)
        model.sceneChanged(.background)
        continuation.yield(login)
        continuation.finish()
        await task.value
        XCTAssertTrue(login.isLocked)
        XCTAssertTrue(login.requestedIDs.isEmpty)
        XCTAssertNil(model.code)
        XCTAssertFalse(model.busy)
    }

    @MainActor
    func testCancelledAuthenticationLeavesNoDisplayState() async {
        let model = VaultModel { throw LumaError.Authentication }
        await model.unlock()
        XCTAssertFalse(model.busy)
        XCTAssertTrue(model.entries.isEmpty)
        XCTAssertNil(model.code)
        XCTAssertNotNil(model.message)
    }
}
