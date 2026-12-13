// ---
// title: ApprovalQueueAndSessionTests
// description: Touch ID 1회 잠금 해제 세션, 동시 잠금 해제 차단, FIFO 대기열 선택 승인·거절·이탈 회수 테스트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 대기열 적재 시 자동 Touch ID 팝업이 절대 발생하지 않고, 1회 잠금 해제 후 마우스 클릭으로 여러 요청을
//   안전하게 승인하며, 만료·즉시 잠금·취소 시 Fail-Closed가 유지되는지 결정론적으로 검증해야 한다.
// [동작] 모의 시계·모의 생체 해제기·소프트웨어 P-256 서명기로 UnlockSessionManager와 ApprovalQueueCoordinator를 검증한다.
// [확인] swift test 로 전수 통과를 확인한다.
// [한계] Apple Secure Enclave 실하드웨어 호출은 호스트 macOS에서 별도 실측한다.

import CryptoKit
import EnclaveSSHQueueCore
import Foundation
import Testing

final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ start: Date = Date(timeIntervalSince1970: 1_700_000_000)) {
        self.current = start
    }

    func now() -> Date {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    func advance(by seconds: TimeInterval) {
        lock.lock()
        current = current.addingTimeInterval(seconds)
        lock.unlock()
    }
}

final class FakeAuthToken: AuthSessionToken, @unchecked Sendable {
    private let lock = NSLock()
    private var invalidatedFlag = false

    var isInvalidated: Bool {
        lock.lock()
        defer { lock.unlock() }
        return invalidatedFlag
    }

    func invalidate() {
        lock.lock()
        invalidatedFlag = true
        lock.unlock()
    }
}

final class FakeBiometricUnlocker: BiometricUnlocker, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    private var createdTokens: [FakeAuthToken] = []
    private let delayNanoseconds: UInt64

    init(delayNanoseconds: UInt64 = 0) {
        self.delayNanoseconds = delayNanoseconds
    }

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }

    var latestToken: FakeAuthToken? {
        lock.lock()
        defer { lock.unlock() }
        return createdTokens.last
    }

    func unlock(duration: TimeInterval, reason: String) async throws -> any AuthSessionToken {
        if delayNanoseconds > 0 {
            try? await Task.sleep(nanoseconds: delayNanoseconds)
        }
        let token = FakeAuthToken()
        lock.withLock {
            calls += 1
            createdTokens.append(token)
        }
        return token
    }
}

final class InMemoryP256Signer: HardwareKeySigner, @unchecked Sendable {
    let signerHandle: P256.Signing.PrivateKey
    let metadata: ManagedKeyMetadata

    init(name: String = "test-github", requiresBiometry: Bool = true) throws {
        self.signerHandle = P256.Signing.PrivateKey()
        let blob = try OpenSSHECDSA.encodePublicKeyBlob(
            x963PublicKey: signerHandle.publicKey.x963Representation
        )
        self.metadata = ManagedKeyMetadata(
            id: UUID(),
            name: name,
            fingerprint: OpenSSHECDSA.fingerprintSHA256(publicKeyBlob: blob),
            publicKeyBlob: blob,
            publicKeyOpenSSH: OpenSSHECDSA.formatAuthorizedKeyLine(publicKeyBlob: blob, comment: "\(name)@test"),
            requiresBiometry: requiresBiometry,
            createdAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
    }

    func listIdentities() -> [SSHPublicIdentity] {
        [SSHPublicIdentity(keyBlob: metadata.publicKeyBlob, comment: "\(metadata.name)@test")]
    }

    func listKeys() -> [ManagedKeyMetadata] {
        [metadata]
    }

    func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata? {
        publicKeyBlob == metadata.publicKeyBlob ? metadata : nil
    }

    func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        guard keyId == metadata.id else {
            throw KeyStoreError.keyNotFound(keyId.uuidString)
        }
        if metadata.requiresBiometry {
            guard let fake = authToken as? FakeAuthToken else {
                throw KeyStoreError.biometricTokenRequired
            }
            guard !fake.isInvalidated else {
                throw KeyStoreError.biometricTokenInvalidated
            }
        }
        let sig = try signerHandle.signature(for: payload)
        return try OpenSSHECDSA.encodeSignatureBlob(rawSignature64Bytes: sig.rawRepresentation)
    }
}

@Suite("Approval Queue & Unlock Session")
struct ApprovalQueueAndSessionTests {
    @Test("UnlockSession enforces single-flight, duration bounds, expiry, and immediate invalidation")
    func unlockSessionSingleFlightExpiryAndInvalidation() async throws {
        let clock = TestClock()
        let unlocker = FakeBiometricUnlocker(delayNanoseconds: 60_000_000)
        let session = UnlockSessionManager(unlocker: unlocker, clock: { clock.now() })

        await #expect(throws: UnlockSessionError.invalidDuration(301)) {
            _ = try await session.unlock(duration: 301)
        }

        async let firstUnlock = session.unlock(duration: 60)
        try await Task.sleep(nanoseconds: 10_000_000)
        await #expect(throws: UnlockSessionError.alreadyAuthenticating) {
            _ = try await session.unlock(duration: 60)
        }

        let state = try await firstUnlock
        #expect(state.isUnlocked)
        #expect(state.remainingSeconds == 60)
        #expect(unlocker.callCount == 1)
        let token = try #require(unlocker.latestToken)
        #expect(!token.isInvalidated)

        clock.advance(by: 61)
        let expiredToken = await session.validToken()
        #expect(expiredToken == nil)
        #expect(token.isInvalidated)
        let lockedState = await session.state()
        #expect(!lockedState.isUnlocked)
    }

    @Test("Queue enqueues silently and allows 1-time unlock with multi-click approval")
    func queueEnqueuesWithoutPromptAndSupportsSingleUnlockMultiClickApproval() async throws {
        let clock = TestClock()
        let unlocker = FakeBiometricUnlocker()
        let signer = try InMemoryP256Signer(name: "github-auth", requiresBiometry: true)
        let session = UnlockSessionManager(unlocker: unlocker, clock: { clock.now() })
        let coordinator = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: session,
            clock: { clock.now() }
        )

        let peer = PeerProcessInfo(pid: 999, executableName: "ssh", executablePath: "/usr/bin/ssh", parentSummary: "git")
        let id1 = UUID()
        let id2 = UUID()
        let id3 = UUID()

        let task1 = Task {
            await coordinator.enqueueSignRequest(
                requestID: id1,
                keyBlob: signer.metadata.publicKeyBlob,
                payload: Data("req-1".utf8),
                peer: peer
            )
        }
        let task2 = Task {
            await coordinator.enqueueSignRequest(
                requestID: id2,
                keyBlob: signer.metadata.publicKeyBlob,
                payload: Data("req-2".utf8),
                peer: peer
            )
        }
        let task3 = Task {
            await coordinator.enqueueSignRequest(
                requestID: id3,
                keyBlob: signer.metadata.publicKeyBlob,
                payload: Data("req-3".utf8),
                peer: peer
            )
        }

        for _ in 0 ..< 50 {
            if await coordinator.snapshot().pending.count == 3 { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let snap1 = await coordinator.snapshot()
        #expect(snap1.pending.count == 3)
        #expect(unlocker.callCount == 0)

        let lockedAttempt = await coordinator.approve(requestID: id1)
        if case .failure(.sessionLocked) = lockedAttempt {
        } else {
            Issue.record("Expected .failure(.sessionLocked), got \(lockedAttempt)")
        }
        #expect(await coordinator.snapshot().pending.count == 3)

        await coordinator.reject(requestID: id2)
        #expect(await task2.value == .failure)
        #expect(unlocker.callCount == 0)

        _ = try await coordinator.unlock(duration: 180)
        #expect(unlocker.callCount == 1)

        try await coordinator.approve(requestID: id1).get()
        try await coordinator.approve(requestID: id3).get()
        #expect(unlocker.callCount == 1)

        if case .signResponse = await task1.value {
        } else {
            Issue.record("Expected signResponse for req-1")
        }
        if case .signResponse = await task3.value {
        } else {
            Issue.record("Expected signResponse for req-3")
        }

        await coordinator.lockNow()
        #expect(unlocker.latestToken?.isInvalidated == true)
        let finalSnap = await coordinator.snapshot()
        #expect(finalSnap.pending.isEmpty)
        #expect(finalSnap.recentHistory.count == 3)
    }

    @Test("Queue rejects unknown keys and enforces capacity ceiling Fail-Closed")
    func queueRejectsUnknownKeyAndOverflowCleanly() async throws {
        let signer = try InMemoryP256Signer(requiresBiometry: false)
        let session = UnlockSessionManager(unlocker: FakeBiometricUnlocker())
        let coordinator = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: session,
            maxPendingRequests: 1
        )
        let peer = PeerProcessInfo(pid: 1, executableName: "ssh", executablePath: "/usr/bin/ssh")

        let unknownResp = await coordinator.enqueueSignRequest(
            keyBlob: Data([1, 2, 3]),
            payload: Data("x".utf8),
            peer: peer
        )
        #expect(unknownResp == .failure)

        let id1 = UUID()
        let firstTask = Task {
            await coordinator.enqueueSignRequest(
                requestID: id1,
                keyBlob: signer.metadata.publicKeyBlob,
                payload: Data("first".utf8),
                peer: peer
            )
        }
        for _ in 0 ..< 50 {
            if await coordinator.snapshot().pending.count == 1 { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let overflowResp = await coordinator.enqueueSignRequest(
            keyBlob: signer.metadata.publicKeyBlob,
            payload: Data("second".utf8),
            peer: peer
        )
        #expect(overflowResp == .failure)

        await coordinator.reject(requestID: id1)
        _ = await firstTask.value
    }
}
