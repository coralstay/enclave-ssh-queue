// ---
// title: ApprovalQueue
// description: 트랜잭션 아웃박스 기반 SSH 서명 승인 코디네이터 (액터 상태·잠금 세션·요청 적재 경로)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-23'
// ---
// [왜] 다중 SSH 서명 요청이 몰릴 때 Touch ID 자동 팝업 교착을 원천 차단하고, 사람 키는 아웃박스 적재 후
//   토글 ON + 마우스 클릭으로 정확히 1회만 서명하며, AI 키는 대기열 블로킹 없이 즉시 서명하되 감사 원장을 남겨야 한다.
// [동작] OutboxStore(SQLite WAL)와 연동해 사전 연결 게이트·PID 바인딩 단일 사용 티켓·자동/수동 서명 적재 경로를 조정한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 동시 다중 요청, 중복 클릭 단일 서명, AI 자동 서명, 이탈 멱등성, 재시작 복구를 검증한다.
// [한계] 동시 수동 대기 요청 상한 64건, UI 표시 최근 감사 이력 100건으로 메모리를 고정한다.

import Foundation

public actor ApprovalQueueCoordinator {
    public static let defaultMaxPendingRequests = 64
    public static let defaultMaxHistoryEntries = 100
    public static let defaultGateGrantTTLSeconds: TimeInterval = 30.0

    internal enum EntryDelivery {
        case sshSign(payload: Data, continuation: CheckedContinuation<SSHAgentResponse, Never>)
        case preConnectGate(continuation: CheckedContinuation<GateServerReply, Never>)

        func resumeFailureOrRejected(reason: String) {
            switch self {
            case let .sshSign(_, continuation):
                continuation.resume(returning: .failure)
            case let .preConnectGate(continuation):
                continuation.resume(returning: GateServerReply(decision: .rejected, message: reason))
            }
        }

        func resumeSplitRequested(message: String) {
            switch self {
            case let .sshSign(_, continuation):
                continuation.resume(returning: .failure)
            case let .preConnectGate(continuation):
                continuation.resume(returning: GateServerReply(decision: .splitRequested, message: message))
            }
        }
    }

    internal struct QueuedEntry {
        var request: PendingSignRequest
        let delivery: EntryDelivery
    }

    internal struct GateApprovalGrant {
        let originRequest: PendingSignRequest
        let boundPID: Int32
        let expiresAt: Date
    }

    internal let signer: any HardwareKeySigner
    internal let unlockSession: UnlockSessionManager
    internal let outboxStore: OutboxStore?
    internal let maxPendingRequests: Int
    internal let maxHistoryEntries: Int
    internal let gateGrantTTLSeconds: TimeInterval
    internal let clock: @Sendable () -> Date
    internal let resolveITermTitles: Bool
    /// Dedicated serial queue so blocking Secure Enclave IPC never stalls Swift's cooperative pool.
    internal let hardwareSignQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.hardware-sign")
    /// Dedicated concurrent GCD queue so blocking git/osascript metadata subprocesses never stall Swift's cooperative pool.
    internal let metadataIOQueue = DispatchQueue(
        label: "com.coralstay.enclave-ssh-queue.metadata-io",
        qos: .userInitiated,
        attributes: .concurrent
    )

    internal var queue: [QueuedEntry] = []
    internal var gateGrants: [GateApprovalGrant] = []
    internal var preCancelledIDs: Set<UUID> = []
    internal var resolvedIDsOrder: [UUID] = []
    internal var resolvedIDsSet: Set<UUID> = []
    internal var history: [AuditLogEntry] = []
    internal var observers: [UUID: @Sendable (QueueSnapshot) -> Void] = [:]

    public init(
        signer: any HardwareKeySigner,
        unlockSession: UnlockSessionManager,
        outboxStore: OutboxStore? = nil,
        maxPendingRequests: Int = ApprovalQueueCoordinator.defaultMaxPendingRequests,
        maxHistoryEntries: Int = ApprovalQueueCoordinator.defaultMaxHistoryEntries,
        gateGrantTTLSeconds: TimeInterval = ApprovalQueueCoordinator.defaultGateGrantTTLSeconds,
        resolveITermTitles: Bool = true,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.signer = signer
        self.unlockSession = unlockSession
        self.outboxStore = outboxStore
        self.maxPendingRequests = maxPendingRequests
        self.maxHistoryEntries = maxHistoryEntries
        self.gateGrantTTLSeconds = max(1.0, gateGrantTTLSeconds)
        self.resolveITermTitles = resolveITermTitles
        self.clock = clock

        if let outboxStore {
            _ = try? outboxStore.recoverOrphansOnStartup(now: clock())
            if let persisted = try? outboxStore.fetchRecentCompleted(limit: maxHistoryEntries) {
                self.history = persisted.map { AuditLogEntry.from(record: $0) }
            }
        }
    }

    public func addObserver(_ handler: @escaping @Sendable (QueueSnapshot) -> Void) async -> UUID {
        let observerID = UUID()
        observers[observerID] = handler
        let currentSnapshot = await snapshot()
        handler(currentSnapshot)
        return observerID
    }

    public func removeObserver(_ id: UUID) {
        observers.removeValue(forKey: id)
    }

    public func listIdentities() -> [SSHPublicIdentity] {
        signer.listIdentities()
    }

    public func listKeys() -> [ManagedKeyMetadata] {
        signer.listKeys()
    }

    public func snapshot() async -> QueueSnapshot {
        sweepExpiredGateGrants(at: clock())
        let unlockState = await unlockSession.state()
        return QueueSnapshot(
            pending: queue.map(\.request),
            recentHistory: history,
            unlockState: unlockState
        )
    }

    /// Enables indefinite manual-toggle approval mode (1x Touch ID).
    public func unlockToggle() async throws -> UnlockSessionState {
        let state = try await unlockSession.unlockToggle()
        await notifyObservers()
        return state
    }

    /// Backward-compatible timed unlock for legacy biometry-timed keys.
    public func unlock(duration: TimeInterval) async throws -> UnlockSessionState {
        let state = try await unlockSession.unlock(duration: duration)
        await notifyObservers()
        return state
    }

    public func lockNow() async {
        await unlockSession.lockNow()
        let now = clock()
        if !gateGrants.isEmpty {
            let revokedGrants = gateGrants
            gateGrants.removeAll()
            let reason = "서명 전 토글이 잠겨 게이트 승인을 회수했습니다."
            for grant in revokedGrants {
                _ = try? outboxStore?.completeFailed(id: grant.originRequest.id, reason: reason, at: now)
                recordHistory(from: grant.originRequest, outcome: .signingFailed(reason), at: now)
            }
        }
        await notifyObservers()
    }

    /// Suspends a `git` pre-connect gate (`core.sshCommand = enclave-ssh-queue ssh-gate`) BEFORE opening
    /// any TCP connection to GitHub — completely eliminating GitHub's ~120s LoginGraceTime idle timeout.
    public func enqueuePreConnectGate(
        requestID: UUID = UUID(),
        hostSummary: String,
        remoteCommand: String,
        peer: PeerProcessInfo
    ) async -> GateServerReply {
        let now = clock()
        sweepExpiredGateGrants(at: now)

        let keys = signer.listKeys()
        let preferredAuthKeyNames: Set<String> = ["human-auth-github", "github-auth"]
        let selectedKey = keys.first(where: { preferredAuthKeyNames.contains($0.name) && $0.approvalPolicy.requiresUnlockedSession })
            ?? keys.first(where: { $0.approvalPolicy.requiresUnlockedSession })
        guard let key = selectedKey else {
            return GateServerReply(decision: .bypass, message: "수동 승인 키가 없어 일반 SSH 경로로 진행합니다.")
        }

        let summary = SSHSignPayloadSummary.preConnectGate(host: hostSummary, remoteCommand: remoteCommand)
        let pendingRequest = PendingSignRequest(
            id: requestID,
            requestKind: .preConnectGate,
            keyId: key.id,
            keyName: key.name,
            keyFingerprint: key.fingerprint,
            approvalPolicy: key.approvalPolicy,
            payloadSummary: summary,
            peer: peer,
            createdAt: now
        )

        guard queue.count < maxPendingRequests else {
            let message = "대기열 상한(\(maxPendingRequests)) 초과"
            recordQueueOverflowFailure(request: pendingRequest, message: message, at: now)
            await notifyObservers()
            return GateServerReply(decision: .error, message: message)
        }

        return await suspendPreConnectGateRequest(pendingRequest, enqueuedAt: now)
    }

    /// Suspends manual-approval keys in the durable outbox; immediately signs auto-sign AI keys with audit logging.
    /// When an already-approved `ssh-gate` process execv'd into `/usr/bin/ssh` with the exact same PID,
    /// consumes its single-use PID-bound grant atomically so the user never approves twice.
    public func enqueueSignRequest(
        requestID: UUID = UUID(),
        keyBlob: Data,
        payload: Data,
        peer: PeerProcessInfo
    ) async -> SSHAgentResponse {
        guard let key = signer.lookupKey(publicKeyBlob: keyBlob) else {
            return .failure
        }

        let summary = SSHPayloadInspector.inspect(payload)
        let now = clock()
        sweepExpiredGateGrants(at: now)

        let pendingRequest = PendingSignRequest(
            id: requestID,
            requestKind: .sshSign,
            keyId: key.id,
            keyName: key.name,
            keyFingerprint: key.fingerprint,
            approvalPolicy: key.approvalPolicy,
            payloadSummary: summary,
            peer: peer,
            createdAt: now
        )

        if let handoffResponse = await tryConsumeMatchingGateGrant(
            requestID: requestID,
            key: key,
            payload: payload,
            peerPID: peer.pid,
            at: now
        ) {
            return handoffResponse
        }

        if key.approvalPolicy == .autoSign {
            return await executeAutoSignRequest(pendingRequest, payload: payload, startedAt: now)
        }

        guard queue.count < maxPendingRequests else {
            let message = "대기열 상한(\(maxPendingRequests)) 초과"
            recordQueueOverflowFailure(request: pendingRequest, message: message, at: now)
            await notifyObservers()
            return .failure
        }

        return await suspendManualSignRequest(pendingRequest, payload: payload, enqueuedAt: now)
    }

    private func tryConsumeMatchingGateGrant(
        requestID: UUID,
        key: ManagedKeyMetadata,
        payload: Data,
        peerPID: Int32,
        at now: Date
    ) async -> SSHAgentResponse? {
        guard key.approvalPolicy.requiresUnlockedSession,
              peerPID > 1,
              gateGrants.contains(where: { $0.boundPID == peerPID && $0.expiresAt > now }),
              let authToken = await unlockSession.validToken()
        else { return nil }

        let postAwaitNow = clock()
        sweepExpiredGateGrants(at: postAwaitNow)
        guard let freshGrantIndex = gateGrants.firstIndex(where: { $0.boundPID == peerPID && $0.expiresAt > postAwaitNow }) else {
            return nil
        }

        let grant = gateGrants.remove(at: freshGrantIndex)
        do {
            let signatureBlob = try await performHardwareSignOffActor(
                keyId: key.id,
                payload: payload,
                authToken: authToken
            )
            let doneAt = clock()
            _ = try? outboxStore?.completeApproved(id: grant.originRequest.id, at: doneAt)
            markResolved(requestID)
            recordHistory(from: grant.originRequest, outcome: .approved, at: doneAt)
            await notifyObservers()
            return .signResponse(signatureBlob: signatureBlob)
        } catch {
            let failAt = clock()
            let message = error.localizedDescription
            _ = try? outboxStore?.completeFailed(id: grant.originRequest.id, reason: message, at: failAt)
            markResolved(requestID)
            recordHistory(from: grant.originRequest, outcome: .signingFailed(message), at: failAt)
            await notifyObservers()
            return .failure
        }
    }

    private func executeAutoSignRequest(
        _ pendingRequest: PendingSignRequest,
        payload: Data,
        startedAt now: Date
    ) async -> SSHAgentResponse {
        let signingRecord = makeOutboxRecord(from: pendingRequest, status: .signing, at: now)
        try? outboxStore?.insert(signingRecord)
        do {
            let signatureBlob = try await performHardwareSignOffActor(
                keyId: pendingRequest.keyId,
                payload: payload,
                authToken: nil
            )
            let doneAt = clock()
            _ = try? outboxStore?.completeAutoApproved(id: pendingRequest.id, at: doneAt)
            markResolved(pendingRequest.id)
            recordHistory(from: pendingRequest, outcome: .autoApproved, at: doneAt)
            await notifyObservers()
            return .signResponse(signatureBlob: signatureBlob)
        } catch {
            let failAt = clock()
            let message = error.localizedDescription
            _ = try? outboxStore?.completeFailed(id: pendingRequest.id, reason: message, at: failAt)
            markResolved(pendingRequest.id)
            recordHistory(from: pendingRequest, outcome: .signingFailed(message), at: failAt)
            await notifyObservers()
            return .failure
        }
    }

    private func suspendPreConnectGateRequest(
        _ pendingRequest: PendingSignRequest,
        enqueuedAt now: Date
    ) async -> GateServerReply {
        let requestID = pendingRequest.id
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled || preCancelledIDs.remove(requestID) != nil {
                    recordImmediateDisconnect(request: pendingRequest, at: now)
                    continuation.resume(returning: GateServerReply(decision: .rejected, message: "클라이언트 연결 종료"))
                    return
                }
                enqueueEntry(
                    QueuedEntry(request: pendingRequest, delivery: .preConnectGate(continuation: continuation)),
                    at: now
                )
            }
        } onCancel: {
            Task { await self.cancelDisconnectedRequest(id: requestID) }
        }
    }

    private func suspendManualSignRequest(
        _ pendingRequest: PendingSignRequest,
        payload: Data,
        enqueuedAt now: Date
    ) async -> SSHAgentResponse {
        let requestID = pendingRequest.id
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled || preCancelledIDs.remove(requestID) != nil {
                    recordImmediateDisconnect(request: pendingRequest, at: now)
                    continuation.resume(returning: .failure)
                    return
                }
                enqueueEntry(
                    QueuedEntry(
                        request: pendingRequest,
                        delivery: .sshSign(payload: payload, continuation: continuation)
                    ),
                    at: now
                )
            }
        } onCancel: {
            Task { await self.cancelDisconnectedRequest(id: requestID) }
        }
    }

    private func recordQueueOverflowFailure(request: PendingSignRequest, message: String, at now: Date) {
        let failedRecord = makeOutboxRecord(from: request, status: .failed, at: now, failureReason: message)
        try? outboxStore?.insert(failedRecord)
        markResolved(request.id)
        recordHistory(from: request, outcome: .signingFailed(message), at: now)
    }

    private func recordImmediateDisconnect(request: PendingSignRequest, at now: Date) {
        let disconnectRecord = makeOutboxRecord(from: request, status: .disconnected, at: now)
        try? outboxStore?.insert(disconnectRecord)
        markResolved(request.id)
        recordHistory(from: request, outcome: .clientDisconnected, at: now)
        Task { await self.notifyObservers() }
    }

    private func enqueueEntry(_ entry: QueuedEntry, at now: Date) {
        let enqueuedRecord = makeOutboxRecord(from: entry.request, status: .enqueued, at: now)
        try? outboxStore?.insert(enqueuedRecord)
        queue.append(entry)
        Task { await self.notifyObservers() }
        spawnAsyncEnrichment(for: entry.request)
    }
}
