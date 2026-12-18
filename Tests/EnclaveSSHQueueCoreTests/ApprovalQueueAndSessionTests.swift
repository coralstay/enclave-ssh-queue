// ---
// title: ApprovalQueueAndSessionTests
// description: Touch ID 1회 ON/OFF 토글 · 세대 재진입 차단 · SQLite WAL 트랜잭션 아웃박스 · AI 자동 서명 · 피어 세션 파서 테스트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-17'
// ---
// [왜] 무기한 Touch ID 토글·액터 재진입 차단·SQLite WAL 트랜잭션 아웃박스 단일 점유·AI 자동 서명 분리·이탈 멱등성·
//   KERN_PROCARGS2 세션/창 파서가 동시성 조건에서 정확히 동작하는지 결정론적으로 검증해야 한다.
// [동작] 모의 시계·모의 생체 해제기·소프트웨어 P-256 다중 키 서명기·인메모리 SQLite 아웃박스로 코어 전 계층을 검증한다.
// [확인] swift test 로 전수 통과를 확인한다.
// [한계] Apple Secure Enclave 실하드웨어 호출은 호스트 macOS에서 별도 실측한다.

import CryptoKit
import EnclaveSSHQueueCore
import Foundation
import Testing

/// Executes blocking POSIX/Process calls on a dedicated GCD queue so they NEVER starve
/// Swift's fixed-size cooperative concurrency thread pool (e.g. 3-core macOS CI runners).
func runOffCooperativePool<T: Sendable>(
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                continuation.resume(returning: try work())
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

func runOffCooperativePool<T: Sendable>(
    _ work: @escaping @Sendable () -> T
) async -> T {
    await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(returning: work())
        }
    }
}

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

    func unlock(mode: BiometricAuthMode, reason: String) async throws -> any AuthSessionToken {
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
    struct Entry: Sendable {
        let handle: P256.Signing.PrivateKey
        let metadata: ManagedKeyMetadata
    }

    private let lock = NSLock()
    private var entries: [Entry]
    private var signCountByKey: [UUID: Int] = [:]

    var metadata: ManagedKeyMetadata { entries[0].metadata }

    init(name: String = "test-github", approvalPolicy: KeyApprovalPolicy = .toggleClick) throws {
        let entry = try Self.makeEntry(name: name, policy: approvalPolicy)
        self.entries = [entry]
    }

    init(specs: [(name: String, policy: KeyApprovalPolicy)]) throws {
        self.entries = try specs.map { try Self.makeEntry(name: $0.name, policy: $0.policy) }
    }

    private static func makeEntry(name: String, policy: KeyApprovalPolicy) throws -> Entry {
        let handle = P256.Signing.PrivateKey()
        let blob = try OpenSSHECDSA.encodePublicKeyBlob(
            x963PublicKey: handle.publicKey.x963Representation
        )
        let meta = ManagedKeyMetadata(
            id: UUID(),
            name: name,
            fingerprint: OpenSSHECDSA.fingerprintSHA256(publicKeyBlob: blob),
            publicKeyBlob: blob,
            publicKeyOpenSSH: OpenSSHECDSA.formatAuthorizedKeyLine(publicKeyBlob: blob, comment: "\(name)@test"),
            approvalPolicy: policy,
            createdAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        return Entry(handle: handle, metadata: meta)
    }

    func metadata(named name: String) -> ManagedKeyMetadata? {
        entries.first { $0.metadata.name == name }?.metadata
    }

    func signCount(for keyId: UUID) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return signCountByKey[keyId] ?? 0
    }

    func listIdentities() -> [SSHPublicIdentity] {
        entries.map { SSHPublicIdentity(keyBlob: $0.metadata.publicKeyBlob, comment: "\($0.metadata.name)@test") }
    }

    func listKeys() -> [ManagedKeyMetadata] {
        entries.map(\.metadata)
    }

    func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata? {
        entries.first { $0.metadata.publicKeyBlob == publicKeyBlob }?.metadata
    }

    func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        guard let entry = entries.first(where: { $0.metadata.id == keyId }) else {
            throw KeyStoreError.keyNotFound(keyId.uuidString)
        }
        if entry.metadata.approvalPolicy.requiresUnlockedSession {
            guard let fake = authToken as? FakeAuthToken else {
                throw KeyStoreError.biometricTokenRequired
            }
            guard !fake.isInvalidated else {
                throw KeyStoreError.biometricTokenInvalidated
            }
        }
        lock.lock()
        signCountByKey[keyId, default: 0] += 1
        lock.unlock()
        let sig = try entry.handle.signature(for: payload)
        return try OpenSSHECDSA.encodeSignatureBlob(rawSignature64Bytes: sig.rawRepresentation)
    }
}

@Suite("Approval Queue, Outbox & Toggle Session")
struct ApprovalQueueAndSessionTests {
    @Test("Toggle mode stays unlocked indefinitely until manual lockNow and guards actor reentrancy")
    func toggleModeIndefiniteAndReentrancyGuard() async throws {
        let clock = TestClock()
        let unlocker = FakeBiometricUnlocker(delayNanoseconds: 60_000_000)
        let session = UnlockSessionManager(unlocker: unlocker, clock: { clock.now() })

        // 1) Reentrancy guard: lockNow() called while Touch ID is in flight must discard the late token.
        let inFlight = Task {
            try await session.unlockToggle()
        }
        try await Task.sleep(nanoseconds: 15_000_000)
        await session.lockNow()
        do {
            _ = try await inFlight.value
            Issue.record("Expected cancelledDuringAuthentication when lockNow raced unlockToggle")
        } catch let err as UnlockSessionError {
            #expect(err == .cancelledDuringAuthentication)
        }
        #expect(unlocker.latestToken?.isInvalidated == true)
        #expect(await session.state().isUnlocked == false)

        // 2) Single-flight toggle unlock succeeds and persists past 10 hours until manual OFF.
        async let firstUnlock = session.unlockToggle()
        try await Task.sleep(nanoseconds: 15_000_000)
        await #expect(throws: UnlockSessionError.alreadyAuthenticating) {
            _ = try await session.unlockToggle()
        }

        let state = try await firstUnlock
        #expect(state.isUnlocked == true)
        #expect(state.isToggleMode == true)
        #expect(state.expiresAt == nil)

        clock.advance(by: 36_000) // 10 hours later — still ON in toggle mode!
        #expect(await session.state().isUnlocked == true)
        #expect(await session.validToken() != nil)

        await session.lockNow()
        #expect(await session.state().isUnlocked == false)
        #expect(await session.validToken() == nil)
        #expect(unlocker.latestToken?.isInvalidated == true)
    }

    @Test("Timed unlock still enforces 300s ceiling and expiry for legacy biometry-timed keys")
    func timedUnlockLegacyBoundsAndExpiry() async throws {
        let clock = TestClock()
        let unlocker = FakeBiometricUnlocker()
        let session = UnlockSessionManager(unlocker: unlocker, clock: { clock.now() })

        await #expect(throws: UnlockSessionError.invalidDuration(301)) {
            _ = try await session.unlock(duration: 301)
        }

        let state = try await session.unlock(duration: 60)
        #expect(state.isUnlocked)
        #expect(!state.isToggleMode)
        #expect(state.remainingSeconds == 60)

        clock.advance(by: 61)
        #expect(await session.validToken() == nil)
        #expect(await session.state().isUnlocked == false)
    }

    @Test("Transactional outbox enforces single claim, idempotent disconnect, AI auto-sign, and startup orphan recovery")
    func transactionalOutboxAndMultiPolicyCoordination() async throws {
        let clock = TestClock()
        let unlocker = FakeBiometricUnlocker()
        let outbox = try OutboxStore(databasePath: ":memory:")
        let signer = try InMemoryP256Signer(specs: [
            (name: "github-auth", policy: .toggleClick),
            (name: "ai-antigravity", policy: .autoSign),
        ])
        let humanKey = try #require(signer.metadata(named: "github-auth"))
        let aiKey = try #require(signer.metadata(named: "ai-antigravity"))

        let session = UnlockSessionManager(unlocker: unlocker, clock: { clock.now() })
        let coordinator = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: session,
            outboxStore: outbox,
            resolveITermTitles: false,
            clock: { clock.now() }
        )

        let peer = PeerProcessInfo(
            pid: 999,
            executableName: "ssh",
            executablePath: "/usr/bin/ssh",
            parentSummary: "git (PID 998)",
            sessionContext: PeerSessionContext(
                callerKind: "Antigravity",
                sessionID: "agy:4158f7c7",
                terminalWindow: "iTerm2 창 #1 · 탭 #1 (ttys000)",
                workingDirectory: "~/githubs/settlebook",
                commandSummary: "git push origin main"
            )
        )

        // 1) AI auto-sign key signs immediately without toggle ON or manual click, and records AUTO_APPROVED in outbox.
        let aiID = UUID()
        let aiResp = await coordinator.enqueueSignRequest(
            requestID: aiID,
            keyBlob: aiKey.publicKeyBlob,
            payload: Data("ai-commit".utf8),
            peer: peer
        )
        if case .signResponse = aiResp {
        } else {
            Issue.record("Expected immediate signResponse for auto-sign AI key")
        }
        #expect(unlocker.callCount == 0)
        #expect(try outbox.fetchRecord(id: aiID)?.status == .autoApproved)
        #expect(try outbox.fetchRecord(id: aiID)?.sessionID == "agy:4158f7c7")

        // 2) Human toggle-click key enqueues 3 requests silently with full metadata.
        let id1 = UUID()
        let id2 = UUID()
        let id3 = UUID()
        let task1 = Task {
            await coordinator.enqueueSignRequest(requestID: id1, keyBlob: humanKey.publicKeyBlob, payload: Data("r1".utf8), peer: peer)
        }
        let task2 = Task {
            await coordinator.enqueueSignRequest(requestID: id2, keyBlob: humanKey.publicKeyBlob, payload: Data("r2".utf8), peer: peer)
        }
        let task3 = Task {
            await coordinator.enqueueSignRequest(requestID: id3, keyBlob: humanKey.publicKeyBlob, payload: Data("r3".utf8), peer: peer)
        }

        for _ in 0 ..< 50 {
            if await coordinator.snapshot().pending.count == 3 { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let snap1 = await coordinator.snapshot()
        #expect(snap1.pending.count == 3)
        #expect(snap1.pending[0].sessionID == "agy:4158f7c7")
        #expect(snap1.pending[0].terminalWindow == "iTerm2 창 #1 · 탭 #1 (ttys000)")
        #expect(snap1.pending[0].overviewLine == "settlebook · git push origin main")
        #expect(unlocker.callCount == 0)

        // Approval blocked while toggle is OFF
        let lockedAttempt = await coordinator.approve(requestID: id1)
        if case .failure(.sessionLocked) = lockedAttempt {
        } else {
            Issue.record("Expected .failure(.sessionLocked), got \(lockedAttempt)")
        }

        // Reject id2
        await coordinator.reject(requestID: id2)
        #expect(await task2.value == .failure)
        #expect(try outbox.fetchRecord(id: id2)?.status == .rejected)

        // Duplicate disconnect cancellation on already-rejected id2 is strictly idempotent
        await coordinator.cancelDisconnectedRequest(id: id2)
        #expect(try outbox.fetchRecord(id: id2)?.status == .rejected)

        // Turn toggle ON with 1x Touch ID and race 2 concurrent approve clicks on id1: must sign strictly once!
        _ = try await coordinator.unlockToggle()
        #expect(unlocker.callCount == 1)

        async let clickA = coordinator.approve(requestID: id1)
        async let clickB = coordinator.approve(requestID: id1)
        let (resA, resB) = await (clickA, clickB)
        let successes = [resA, resB].filter { if case .success = $0 { return true }; return false }.count
        #expect(successes == 1)
        #expect(signer.signCount(for: humanKey.id) == 1)
        #expect(try outbox.fetchRecord(id: id1)?.status == .approved)

        try await coordinator.approve(requestID: id3).get()
        #expect(signer.signCount(for: humanKey.id) == 2)
        if case .signResponse = await task1.value {} else { Issue.record("Expected signResponse for r1") }
        if case .signResponse = await task3.value {} else { Issue.record("Expected signResponse for r3") }

        // 3) Startup orphan recovery marks leftover ENQUEUED/SIGNING rows as ABORTED_ON_RESTART.
        let orphanID = UUID()
        try outbox.insert(
            OutboxRecord(
                id: orphanID,
                status: .enqueued,
                keyId: humanKey.id,
                keyName: humanKey.name,
                keyFingerprint: humanKey.fingerprint,
                keyPolicy: .toggleClick,
                summaryTitle: "SSH 인증",
                summaryDetail: "git",
                commandSummary: "git push",
                workingDirectory: "~/githubs/settlebook",
                sessionID: "agy:deadbeef",
                terminalWindow: "iTerm2 창 #1",
                callerKind: "Antigravity",
                peerPID: 123,
                peerLabel: "ssh (PID 123)",
                createdAt: clock.now(),
                updatedAt: clock.now()
            )
        )
        let recovered = try outbox.recoverOrphansOnStartup(now: clock.now())
        #expect(recovered == 1)
        #expect(try outbox.fetchRecord(id: orphanID)?.status == .abortedOnRestart)
    }

    @Test("Queue rejects unknown keys and enforces capacity ceiling Fail-Closed")
    func queueRejectsUnknownKeyAndOverflowCleanly() async throws {
        let signer = try InMemoryP256Signer(approvalPolicy: .toggleClick)
        let session = UnlockSessionManager(unlocker: FakeBiometricUnlocker())
        let coordinator = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: session,
            maxPendingRequests: 1,
            resolveITermTitles: false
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

    @Test("PeerProcessInspector parses KERN_PROCARGS2 argv/env and iTerm2 coordinates accurately")
    func peerProcessInspectorPureParsers() {
        var raw = Data()
        var argc: Int32 = 3
        withUnsafeBytes(of: &argc) { raw.append(contentsOf: $0) }
        raw.append(Data("/usr/bin/git\0\0\0".utf8))
        raw.append(Data("git\0push\0origin\0".utf8))
        raw.append(Data("ANTIGRAVITY_CONVERSATION_ID=4158f7c7-c7a6\0ITERM_SESSION_ID=w2t1p0:737D06C9-01AB\0".utf8))

        let (argv, env) = PeerProcessInspector.parseProcArgs2(raw)
        #expect(argv == ["git", "push", "origin"])
        #expect(env["ANTIGRAVITY_CONVERSATION_ID"] == "4158f7c7-c7a6")
        #expect(env["ITERM_SESSION_ID"] == "w2t1p0:737D06C9-01AB")

        let parsed = PeerProcessInspector.parseITermSessionID("w2t1p0:737D06C9-01AB")
        #expect(parsed.windowCoord == "창 #3 · 탭 #2")
        #expect(parsed.uuid == "737D06C9-01AB")
    }
}
