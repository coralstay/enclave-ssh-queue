// ---
// title: ApprovalQueue
// description: 트랜잭션 아웃박스 기반 SSH 서명 승인 코디네이터 (AI 자동 서명 분리·단일 점유·액터 밖 직렬 하드웨어 서명·세션/창 메타데이터)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-23'
// ---
// [왜] 다중 SSH 서명 요청이 몰릴 때 Touch ID 자동 팝업 교착을 원천 차단하고, 사람 키는 아웃박스 적재 후
//   토글 ON + 마우스 클릭으로 정확히 1회만 서명하며, AI 키는 대기열 블로킹 없이 즉시 서명하되 감사 원장을 남겨야 한다.
// [동작] OutboxStore(SQLite WAL)에 ENQUEUED -> SIGNING -> APPROVED/FAILED 전이를 원자 기록하고,
//   실제 Secure Enclave 하드웨어 서명은 액터 밖 전용 직렬 큐에서 실행해 협동 스레드 풀 블로킹을 차단한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 동시 다중 요청, 중복 클릭 단일 서명, AI 자동 서명, 이탈 멱등성, 재시작 복구를 검증한다.
// [한계] 동시 수동 대기 요청 상한 64건, UI 표시 최근 감사 이력 100건으로 메모리를 고정한다.

import Darwin
import Foundation

public struct PeerProcessInfo: Equatable, Sendable {
    public let pid: Int32
    public let executableName: String
    public let executablePath: String
    public let parentSummary: String
    public let sessionContext: PeerSessionContext

    public init(
        pid: Int32,
        executableName: String,
        executablePath: String,
        parentSummary: String = "",
        sessionContext: PeerSessionContext = PeerSessionContext()
    ) {
        self.pid = pid
        self.executableName = executableName
        self.executablePath = executablePath
        self.parentSummary = parentSummary
        self.sessionContext = sessionContext
    }

    public var displayLabel: String {
        if parentSummary.isEmpty {
            return "\(executableName) (PID \(pid))"
        }
        return "\(executableName) (PID \(pid)) ← \(parentSummary)"
    }
}

public struct ManagedKeyMetadata: Equatable, Sendable, Identifiable {
    public let id: UUID
    public let name: String
    public let fingerprint: String
    public let publicKeyBlob: Data
    public let publicKeyOpenSSH: String
    public let approvalPolicy: KeyApprovalPolicy
    public let createdAt: Date

    public var requiresBiometry: Bool {
        approvalPolicy.requiresUnlockedSession
    }

    public init(
        id: UUID,
        name: String,
        fingerprint: String,
        publicKeyBlob: Data,
        publicKeyOpenSSH: String,
        approvalPolicy: KeyApprovalPolicy = .toggleClick,
        createdAt: Date
    ) {
        self.id = id
        self.name = name
        self.fingerprint = fingerprint
        self.publicKeyBlob = publicKeyBlob
        self.publicKeyOpenSSH = publicKeyOpenSSH
        self.approvalPolicy = approvalPolicy
        self.createdAt = createdAt
    }

    /// Backward-compatible convenience initializer.
    public init(
        id: UUID,
        name: String,
        fingerprint: String,
        publicKeyBlob: Data,
        publicKeyOpenSSH: String,
        requiresBiometry: Bool,
        createdAt: Date
    ) {
        self.init(
            id: id,
            name: name,
            fingerprint: fingerprint,
            publicKeyBlob: publicKeyBlob,
            publicKeyOpenSSH: publicKeyOpenSSH,
            approvalPolicy: requiresBiometry ? .toggleClick : .autoSign,
            createdAt: createdAt
        )
    }
}

public protocol HardwareKeySigner: Sendable {
    func listIdentities() -> [SSHPublicIdentity]
    func listKeys() -> [ManagedKeyMetadata]
    func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata?
    func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data
}

public enum PendingRequestKind: String, Codable, Equatable, Sendable {
    case sshSign
    case preConnectGate
}

public struct RefreshPendingResult: Equatable, Sendable {
    public let refreshedCount: Int
    public let prunedCount: Int

    public init(refreshedCount: Int, prunedCount: Int) {
        self.refreshedCount = refreshedCount
        self.prunedCount = prunedCount
    }
}

public struct PendingSignRequest: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let requestKind: PendingRequestKind
    public let keyId: UUID
    public let keyName: String
    public let keyFingerprint: String
    public let approvalPolicy: KeyApprovalPolicy
    public let payloadSummary: SSHSignPayloadSummary
    public let peer: PeerProcessInfo
    public let terminalWindow: String
    public let reasonSummary: String
    public let contextLinkURL: String
    public let blastRadius: BlastRadiusReport
    public let createdAt: Date

    public var requiresBiometry: Bool {
        approvalPolicy.requiresUnlockedSession
    }

    public var callerKind: String { peer.sessionContext.callerKind }
    public var sessionID: String { peer.sessionContext.sessionID }
    public var workingDirectory: String { peer.sessionContext.workingDirectory }
    public var commandSummary: String { peer.sessionContext.commandSummary }
    public var sessionLinkURL: String { peer.sessionContext.sessionLinkURL }

    public var overviewLine: String {
        var parts: [String] = []
        if !workingDirectory.isEmpty {
            let repoName = URL(fileURLWithPath: workingDirectory).lastPathComponent
            parts.append(repoName.isEmpty ? workingDirectory : repoName)
        }
        if !commandSummary.isEmpty {
            parts.append(commandSummary)
        } else {
            parts.append(payloadSummary.detailText)
        }
        return parts.joined(separator: " · ")
    }

    public init(
        id: UUID,
        requestKind: PendingRequestKind = .sshSign,
        keyId: UUID,
        keyName: String,
        keyFingerprint: String,
        approvalPolicy: KeyApprovalPolicy,
        payloadSummary: SSHSignPayloadSummary,
        peer: PeerProcessInfo,
        terminalWindow: String? = nil,
        reasonSummary: String? = nil,
        contextLinkURL: String? = nil,
        blastRadius: BlastRadiusReport = BlastRadiusReport(),
        createdAt: Date
    ) {
        self.id = id
        self.requestKind = requestKind
        self.keyId = keyId
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.approvalPolicy = approvalPolicy
        self.payloadSummary = payloadSummary
        self.peer = peer
        self.terminalWindow = terminalWindow ?? peer.sessionContext.terminalWindow
        self.reasonSummary = reasonSummary ?? peer.sessionContext.reasonSummary
        self.contextLinkURL = contextLinkURL ?? peer.sessionContext.contextLinkURL
        self.blastRadius = blastRadius
        self.createdAt = createdAt
    }

    public func withTerminalWindow(_ updatedTitle: String) -> PendingSignRequest {
        PendingSignRequest(
            id: id,
            requestKind: requestKind,
            keyId: keyId,
            keyName: keyName,
            keyFingerprint: keyFingerprint,
            approvalPolicy: approvalPolicy,
            payloadSummary: payloadSummary,
            peer: peer,
            terminalWindow: updatedTitle,
            reasonSummary: reasonSummary,
            contextLinkURL: contextLinkURL,
            blastRadius: blastRadius,
            createdAt: createdAt
        )
    }

    public func withBlastRadius(_ updatedReport: BlastRadiusReport) -> PendingSignRequest {
        PendingSignRequest(
            id: id,
            requestKind: requestKind,
            keyId: keyId,
            keyName: keyName,
            keyFingerprint: keyFingerprint,
            approvalPolicy: approvalPolicy,
            payloadSummary: payloadSummary,
            peer: peer,
            terminalWindow: terminalWindow,
            reasonSummary: reasonSummary,
            contextLinkURL: contextLinkURL,
            blastRadius: updatedReport,
            createdAt: createdAt
        )
    }

    public func withRefreshedMetadata(
        terminalWindow: String,
        reasonSummary: String,
        contextLinkURL: String,
        blastRadius: BlastRadiusReport
    ) -> PendingSignRequest {
        PendingSignRequest(
            id: id,
            requestKind: requestKind,
            keyId: keyId,
            keyName: keyName,
            keyFingerprint: keyFingerprint,
            approvalPolicy: approvalPolicy,
            payloadSummary: payloadSummary,
            peer: peer,
            terminalWindow: terminalWindow,
            reasonSummary: reasonSummary,
            contextLinkURL: contextLinkURL,
            blastRadius: blastRadius,
            createdAt: createdAt
        )
    }
}

public enum DecisionOutcome: Equatable, Sendable {
    case approved
    case autoApproved
    case rejected
    case clientDisconnected
    case abortedOnRestart
    case signingFailed(String)

    public var label: String {
        switch self {
        case .approved:
            return "승인됨"
        case .autoApproved:
            return "자동 승인(AI)"
        case .rejected:
            return "거절됨"
        case .clientDisconnected:
            return "클라이언트 종료"
        case .abortedOnRestart:
            return "재시작 회수"
        case let .signingFailed(message):
            return "서명 실패: \(message)"
        }
    }

    public static func from(outboxStatus: OutboxStatus, failureReason: String?) -> DecisionOutcome {
        switch outboxStatus {
        case .approved: return .approved
        case .autoApproved: return .autoApproved
        case .rejected: return .rejected
        case .disconnected: return .clientDisconnected
        case .abortedOnRestart: return .abortedOnRestart
        case .failed: return .signingFailed(failureReason ?? "알 수 없는 오류")
        case .enqueued, .signing: return .abortedOnRestart
        }
    }
}

public struct AuditLogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let outcome: DecisionOutcome
    public let keyName: String
    public let payloadBadge: String
    public let overviewText: String
    public let callerKind: String
    public let sessionID: String
    public let terminalWindow: String
    public let peerLabel: String
    public let reasonSummary: String
    public let contextLinkURL: String
    public let sessionLinkURL: String
    public let blastRadiusSummary: String

    public init(
        id: UUID = UUID(),
        timestamp: Date,
        outcome: DecisionOutcome,
        keyName: String,
        payloadBadge: String,
        overviewText: String = "",
        callerKind: String = "",
        sessionID: String = "",
        terminalWindow: String = "",
        peerLabel: String,
        reasonSummary: String = "",
        contextLinkURL: String = "",
        sessionLinkURL: String = "",
        blastRadiusSummary: String = ""
    ) {
        self.id = id
        self.timestamp = timestamp
        self.outcome = outcome
        self.keyName = keyName
        self.payloadBadge = payloadBadge
        self.overviewText = overviewText
        self.callerKind = callerKind
        self.sessionID = sessionID
        self.terminalWindow = terminalWindow
        self.peerLabel = peerLabel
        self.reasonSummary = reasonSummary
        self.contextLinkURL = contextLinkURL
        self.sessionLinkURL = sessionLinkURL
        self.blastRadiusSummary = blastRadiusSummary
    }

    public static func from(record: OutboxRecord) -> AuditLogEntry {
        var parts: [String] = []
        if !record.workingDirectory.isEmpty {
            let repoName = URL(fileURLWithPath: record.workingDirectory).lastPathComponent
            parts.append(repoName.isEmpty ? record.workingDirectory : repoName)
        }
        if !record.commandSummary.isEmpty {
            parts.append(record.commandSummary)
        } else if !record.summaryDetail.isEmpty {
            parts.append(record.summaryDetail)
        }
        return AuditLogEntry(
            id: record.id,
            timestamp: record.updatedAt,
            outcome: DecisionOutcome.from(outboxStatus: record.status, failureReason: record.failureReason),
            keyName: record.keyName,
            payloadBadge: record.summaryTitle,
            overviewText: parts.joined(separator: " · "),
            callerKind: record.callerKind,
            sessionID: record.sessionID,
            terminalWindow: record.terminalWindow,
            peerLabel: record.peerLabel,
            reasonSummary: record.reasonSummary,
            contextLinkURL: record.contextLinkURL,
            sessionLinkURL: record.sessionLinkURL,
            blastRadiusSummary: record.blastRadiusSummary
        )
    }
}

public struct QueueSnapshot: Equatable, Sendable {
    public let pending: [PendingSignRequest]
    public let recentHistory: [AuditLogEntry]
    public let unlockState: UnlockSessionState

    public init(
        pending: [PendingSignRequest],
        recentHistory: [AuditLogEntry],
        unlockState: UnlockSessionState
    ) {
        self.pending = pending
        self.recentHistory = recentHistory
        self.unlockState = unlockState
    }
}

public enum ApprovalError: Error, Equatable, Sendable {
    case requestNotFound(UUID)
    case sessionLocked
    case signingFailed(String)
}

public actor ApprovalQueueCoordinator {
    public static let defaultMaxPendingRequests = 64
    public static let defaultMaxHistoryEntries = 100
    public static let defaultGateGrantTTLSeconds: TimeInterval = 30.0

    private enum EntryDelivery {
        case sshSign(payload: Data, continuation: CheckedContinuation<SSHAgentResponse, Never>)
        case preConnectGate(continuation: CheckedContinuation<GateServerReply, Never>)

        func resumeFailureOrRejected(reason: String) {
            switch self {
            case let .sshSign(_, cont):
                cont.resume(returning: .failure)
            case let .preConnectGate(cont):
                cont.resume(returning: GateServerReply(decision: .rejected, message: reason))
            }
        }
    }

    private struct QueuedEntry {
        var request: PendingSignRequest
        let delivery: EntryDelivery
    }

    private struct GateApprovalGrant {
        let originRequest: PendingSignRequest
        let boundPID: Int32
        let expiresAt: Date
    }

    private let signer: any HardwareKeySigner
    private let unlockSession: UnlockSessionManager
    private let outboxStore: OutboxStore?
    private let maxPendingRequests: Int
    private let maxHistoryEntries: Int
    private let gateGrantTTLSeconds: TimeInterval
    private let clock: @Sendable () -> Date
    private let resolveITermTitles: Bool
    /// Dedicated serial queue so blocking Secure Enclave IPC never stalls Swift's cooperative pool.
    private let hardwareSignQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.hardware-sign")
    /// Dedicated concurrent GCD queue so blocking git/osascript metadata subprocesses never stall Swift's cooperative pool.
    private let metadataIOQueue = DispatchQueue(
        label: "com.coralstay.enclave-ssh-queue.metadata-io",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private var queue: [QueuedEntry] = []
    private var gateGrants: [GateApprovalGrant] = []
    private var preCancelledIDs: Set<UUID> = []
    private var resolvedIDsOrder: [UUID] = []
    private var resolvedIDsSet: Set<UUID> = []
    private var history: [AuditLogEntry] = []
    private var observers: [UUID: @Sendable (QueueSnapshot) -> Void] = [:]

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
        let id = UUID()
        observers[id] = handler
        let snap = await snapshot()
        handler(snap)
        return id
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
        // Fail-Closed: purge any unconsumed pre-connect gate grants immediately when locked.
        if !gateGrants.isEmpty {
            let revoked = gateGrants
            gateGrants.removeAll()
            let reason = "서명 전 토글이 잠겨 게이트 승인을 회수했습니다."
            for grant in revoked {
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
        let selectedKey = keys.first(where: { $0.name == "github-auth" && $0.approvalPolicy.requiresUnlockedSession })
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
            let msg = "대기열 상한(\(maxPendingRequests)) 초과"
            let failRecord = makeOutboxRecord(from: pendingRequest, status: .failed, at: now, failureReason: msg)
            try? outboxStore?.insert(failRecord)
            markResolved(requestID)
            recordHistory(from: pendingRequest, outcome: .signingFailed(msg), at: now)
            await notifyObservers()
            return GateServerReply(decision: .error, message: msg)
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled || preCancelledIDs.remove(requestID) != nil {
                    let discRecord = makeOutboxRecord(from: pendingRequest, status: .disconnected, at: now)
                    try? outboxStore?.insert(discRecord)
                    markResolved(requestID)
                    continuation.resume(returning: GateServerReply(decision: .rejected, message: "클라이언트 연결 종료"))
                    recordHistory(from: pendingRequest, outcome: .clientDisconnected, at: now)
                    Task { await self.notifyObservers() }
                    return
                }

                let enqueuedRecord = makeOutboxRecord(from: pendingRequest, status: .enqueued, at: now)
                try? outboxStore?.insert(enqueuedRecord)

                let entry = QueuedEntry(
                    request: pendingRequest,
                    delivery: .preConnectGate(continuation: continuation)
                )
                queue.append(entry)
                Task { await self.notifyObservers() }
                spawnAsyncEnrichment(for: pendingRequest)
            }
        } onCancel: {
            Task { await self.cancelDisconnectedRequest(id: requestID) }
        }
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

        // Single-use PID-bound handoff from an already-approved `ssh-gate` request (exact same PID via execv).
        // Re-check `gateGrants` AFTER `await unlockSession.validToken()` to prevent actor-reentrancy index staleness.
        if key.approvalPolicy.requiresUnlockedSession,
           peer.pid > 1,
           gateGrants.contains(where: { $0.boundPID == peer.pid && $0.expiresAt > now }),
           let authToken = await unlockSession.validToken()
        {
            let postAwaitNow = clock()
            sweepExpiredGateGrants(at: postAwaitNow)
            if let freshGrantIndex = gateGrants.firstIndex(where: { $0.boundPID == peer.pid && $0.expiresAt > postAwaitNow }) {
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
                    let msg = error.localizedDescription
                    _ = try? outboxStore?.completeFailed(id: grant.originRequest.id, reason: msg, at: failAt)
                    markResolved(requestID)
                    recordHistory(from: grant.originRequest, outcome: .signingFailed(msg), at: failAt)
                    await notifyObservers()
                    return .failure
                }
            }
        }

        // Fast path for AI auto-sign keys: execute hardware signing off-actor immediately and log to durable outbox.
        if key.approvalPolicy == .autoSign {
            let signingRecord = makeOutboxRecord(from: pendingRequest, status: .signing, at: now)
            try? outboxStore?.insert(signingRecord)
            do {
                let signatureBlob = try await performHardwareSignOffActor(
                    keyId: key.id,
                    payload: payload,
                    authToken: nil
                )
                let doneAt = clock()
                _ = try? outboxStore?.completeAutoApproved(id: requestID, at: doneAt)
                markResolved(requestID)
                recordHistory(from: pendingRequest, outcome: .autoApproved, at: doneAt)
                await notifyObservers()
                return .signResponse(signatureBlob: signatureBlob)
            } catch {
                let failAt = clock()
                let msg = error.localizedDescription
                _ = try? outboxStore?.completeFailed(id: requestID, reason: msg, at: failAt)
                markResolved(requestID)
                recordHistory(from: pendingRequest, outcome: .signingFailed(msg), at: failAt)
                await notifyObservers()
                return .failure
            }
        }

        // Manual outbox queue path (toggle-click / biometry-timed): never triggers automatic Touch ID popups.
        guard queue.count < maxPendingRequests else {
            let msg = "대기열 상한(\(maxPendingRequests)) 초과"
            let failRecord = makeOutboxRecord(from: pendingRequest, status: .failed, at: now, failureReason: msg)
            try? outboxStore?.insert(failRecord)
            markResolved(requestID)
            recordHistory(from: pendingRequest, outcome: .signingFailed(msg), at: now)
            await notifyObservers()
            return .failure
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled || preCancelledIDs.remove(requestID) != nil {
                    let discRecord = makeOutboxRecord(from: pendingRequest, status: .disconnected, at: now)
                    try? outboxStore?.insert(discRecord)
                    markResolved(requestID)
                    continuation.resume(returning: .failure)
                    recordHistory(from: pendingRequest, outcome: .clientDisconnected, at: now)
                    Task { await self.notifyObservers() }
                    return
                }

                let enqueuedRecord = makeOutboxRecord(from: pendingRequest, status: .enqueued, at: now)
                try? outboxStore?.insert(enqueuedRecord)

                let entry = QueuedEntry(
                    request: pendingRequest,
                    delivery: .sshSign(payload: payload, continuation: continuation)
                )
                queue.append(entry)
                Task { await self.notifyObservers() }
                spawnAsyncEnrichment(for: pendingRequest)
            }
        } onCancel: {
            Task { await self.cancelDisconnectedRequest(id: requestID) }
        }
    }

    private func spawnAsyncEnrichment(for pendingRequest: PendingSignRequest) {
        let requestID = pendingRequest.id
        let ioQueue = metadataIOQueue
        // Best-effort async enrichment of live iTerm2 window/tab title off the Swift cooperative pool.
        if resolveITermTitles, let itermUUID = pendingRequest.peer.sessionContext.itermSessionUUID {
            let baseTitle = pendingRequest.terminalWindow
            ioQueue.async {
                if let liveTitle = PeerProcessInspector.resolveITerm2WindowTitle(sessionUUID: itermUUID) {
                    let enriched = "\(baseTitle) — \(liveTitle)"
                    Task { await self.enrichTerminalTitle(requestID: requestID, terminalWindow: enriched) }
                }
            }
        }

        // Best-effort async blast-radius computation off the Swift cooperative pool.
        let cwdForBlast = pendingRequest.workingDirectory
        let cmdForBlast = pendingRequest.commandSummary
        let isCommitSign = pendingRequest.payloadSummary.badgeTitle.contains("SSHSIG")
        if !cwdForBlast.isEmpty {
            ioQueue.async {
                let report = BlastRadiusAnalyzer.analyze(
                    workingDirectory: cwdForBlast,
                    commandSummary: cmdForBlast,
                    isCommitSigning: isCommitSign
                )
                if !report.isEmpty {
                    Task { await self.enrichBlastRadius(requestID: requestID, report: report) }
                }
            }
        }
    }

    public func approve(requestID: UUID) async -> Result<Void, ApprovalError> {
        sweepExpiredGateGrants(at: clock())
        guard let initialIndex = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return .failure(.requestNotFound(requestID))
        }
        let requiresUnlock = queue[initialIndex].request.approvalPolicy.requiresUnlockedSession

        var token: (any AuthSessionToken)?
        if requiresUnlock {
            guard let valid = await unlockSession.validToken() else {
                await notifyObservers()
                return .failure(.sessionLocked)
            }
            token = valid
        }

        // Re-lookup AFTER actor reentrancy suspension (`await unlockSession.validToken()`):
        // another concurrent `approve` / `approveAll` / disconnect may have mutated `queue` while suspended.
        guard let index = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return .failure(.requestNotFound(requestID))
        }
        let entry = queue[index]

        // Atomic outbox claim (ENQUEUED -> SIGNING) + remove from pending before suspending for hardware I/O.
        let claimTime = clock()
        if let outboxStore {
            let claimed = (try? outboxStore.claimForSigning(id: requestID, at: claimTime)) ?? false
            guard claimed else {
                return .failure(.requestNotFound(requestID))
            }
        }
        queue.remove(at: index)
        markResolved(requestID)

        switch entry.delivery {
        case let .preConnectGate(gateContinuation):
            // Mint a single-use PID-bound grant so the execv'd `/usr/bin/ssh` signs seamlessly ~0.3s later.
            let grant = GateApprovalGrant(
                originRequest: entry.request,
                boundPID: entry.request.peer.pid,
                expiresAt: claimTime.addingTimeInterval(gateGrantTTLSeconds)
            )
            gateGrants.append(grant)
            gateContinuation.resume(returning: GateServerReply(decision: .approved, message: "승인됨"))
            await notifyObservers()
            return .success(())

        case let .sshSign(payload, signContinuation):
            await notifyObservers()
            do {
                let signatureBlob = try await performHardwareSignOffActor(
                    keyId: entry.request.keyId,
                    payload: payload,
                    authToken: token
                )
                let doneAt = clock()
                _ = try? outboxStore?.completeApproved(id: requestID, at: doneAt)
                signContinuation.resume(returning: .signResponse(signatureBlob: signatureBlob))
                recordHistory(from: entry.request, outcome: .approved, at: doneAt)
                await notifyObservers()
                return .success(())
            } catch {
                let failAt = clock()
                let message = error.localizedDescription
                _ = try? outboxStore?.completeFailed(id: requestID, reason: message, at: failAt)
                signContinuation.resume(returning: .failure)
                recordHistory(from: entry.request, outcome: .signingFailed(message), at: failAt)
                await notifyObservers()
                return .failure(.signingFailed(message))
            }
        }
    }

    public func reject(requestID: UUID) async {
        guard let index = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return
        }
        let now = clock()
        _ = try? outboxStore?.markRejected(id: requestID, at: now)
        let entry = queue.remove(at: index)
        markResolved(requestID)
        entry.delivery.resumeFailureOrRejected(reason: "사용자가 요청을 거절했습니다.")
        recordHistory(from: entry.request, outcome: .rejected, at: now)
        await notifyObservers()
    }

    public func approveAll() async -> (approved: Int, failed: Int, locked: Bool) {
        let ids = queue.map(\.request.id)
        var approvedCount = 0
        var failedCount = 0
        for id in ids {
            switch await approve(requestID: id) {
            case .success:
                approvedCount += 1
            case .failure(.sessionLocked):
                return (approvedCount, failedCount, true)
            case .failure:
                failedCount += 1
            }
        }
        return (approvedCount, failedCount, false)
    }

    public func rejectAll() async {
        let ids = queue.map(\.request.id)
        for id in ids {
            await reject(requestID: id)
        }
    }

    /// Refreshes live 1-depth blast radius, 1-line LLM/Git reason summary, iTerm2 title, and peer liveness
    /// for one or all pending outbox items. Strictly read-only (never signs or approves).
    public func refreshPending(requestID: UUID? = nil, checkPeerLiveness: Bool = true) async -> RefreshPendingResult {
        sweepExpiredGateGrants(at: clock())
        let targets: [PendingSignRequest]
        if let requestID {
            targets = queue.map(\.request).filter { $0.id == requestID }
        } else {
            targets = queue.map(\.request)
        }
        guard !targets.isEmpty else {
            return RefreshPendingResult(refreshedCount: 0, prunedCount: 0)
        }

        var refreshedCount = 0
        var prunedCount = 0

        for target in targets {
            // 1. Prune any dead peer whose PID vanished without clean EOF.
            if checkPeerLiveness, target.peer.pid > 1 {
                if kill(target.peer.pid, 0) != 0 && errno == ESRCH {
                    await cancelDisconnectedRequest(id: target.id)
                    prunedCount += 1
                    continue
                }
            }

            // 2. Recompute blast radius + latest 1-line reason/link + live iTerm2 title off the Swift cooperative pool.
            let resolveITerm = resolveITermTitles
            let ioQueue = metadataIOQueue
            let refreshed = await withCheckedContinuation { (continuation: CheckedContinuation<(BlastRadiusReport, String, String, String), Never>) in
                ioQueue.async {
                    let isCommitSign = target.payloadSummary.badgeTitle.contains("SSHSIG")
                    let blast: BlastRadiusReport
                    if !target.workingDirectory.isEmpty {
                        blast = BlastRadiusAnalyzer.analyze(
                            workingDirectory: target.workingDirectory,
                            commandSummary: target.commandSummary,
                            isCommitSigning: isCommitSign
                        )
                    } else {
                        blast = target.blastRadius
                    }

                    let (newReason, newLink) = PeerProcessInspector.refreshReasonAndLink(
                        workingDirectory: target.workingDirectory,
                        commandSummary: target.commandSummary,
                        sessionLinkURL: target.sessionLinkURL,
                        existingReason: target.reasonSummary,
                        existingContextLink: target.contextLinkURL,
                        blastRadius: blast
                    )

                    var newTitle = target.terminalWindow
                    if resolveITerm, let itermUUID = target.peer.sessionContext.itermSessionUUID {
                        if let liveTitle = PeerProcessInspector.resolveITerm2WindowTitle(sessionUUID: itermUUID) {
                            let base = target.peer.sessionContext.terminalWindow
                            newTitle = base.isEmpty ? liveTitle : "\(base) — \(liveTitle)"
                        }
                    }
                    continuation.resume(returning: (blast, newReason, newLink, newTitle))
                }
            }

            guard let idx = queue.firstIndex(where: { $0.request.id == target.id }) else {
                continue
            }
            let (newBlast, newReason, newLink, newTitle) = refreshed
            let updatedReq = queue[idx].request.withRefreshedMetadata(
                terminalWindow: newTitle,
                reasonSummary: newReason,
                contextLinkURL: newLink,
                blastRadius: newBlast
            )
            queue[idx].request = updatedReq

            let now = clock()
            try? outboxStore?.updateBlastRadius(id: target.id, summary: newBlast.summaryLine, json: "", at: now)
            try? outboxStore?.updateReasonContext(
                id: target.id,
                reasonSummary: newReason,
                contextLinkURL: newLink,
                terminalWindow: newTitle,
                at: now
            )
            refreshedCount += 1
        }

        await notifyObservers()
        return RefreshPendingResult(refreshedCount: refreshedCount, prunedCount: prunedCount)
    }

    private func sweepExpiredGateGrants(at now: Date) {
        guard !gateGrants.isEmpty else { return }
        let expired = gateGrants.filter { $0.expiresAt <= now }
        guard !expired.isEmpty else { return }
        gateGrants.removeAll { $0.expiresAt <= now }
        let reason = "게이트 승인 후 \(Int(gateGrantTTLSeconds))초 내 SSH 서명 요청이 도착하지 않았습니다."
        for grant in expired {
            _ = try? outboxStore?.completeFailed(id: grant.originRequest.id, reason: reason, at: now)
            recordHistory(from: grant.originRequest, outcome: .signingFailed(reason), at: now)
        }
    }

    /// Idempotent client disconnect cancellation (never pollutes preCancelledIDs for already-resolved requests).
    public func cancelDisconnectedRequest(id: UUID) async {
        if let index = queue.firstIndex(where: { $0.request.id == id }) {
            let now = clock()
            _ = try? outboxStore?.markDisconnected(id: id, at: now)
            let entry = queue.remove(at: index)
            markResolved(id)
            entry.delivery.resumeFailureOrRejected(reason: "클라이언트 연결 종료")
            recordHistory(from: entry.request, outcome: .clientDisconnected, at: now)
            await notifyObservers()
            return
        }
        // If this request was already approved/rejected/disconnected, ignore duplicate cancellation cleanly.
        if resolvedIDsSet.contains(id) {
            return
        }
        preCancelledIDs.insert(id)
        if preCancelledIDs.count > maxPendingRequests * 4 {
            // Trim only when abnormally high while preserving recent pre-cancellations.
            preCancelledIDs.removeFirst()
        }
    }

    private func enrichTerminalTitle(requestID: UUID, terminalWindow: String) async {
        let now = clock()
        try? outboxStore?.updateTerminalWindow(id: requestID, terminalWindow: terminalWindow, at: now)
        if let idx = queue.firstIndex(where: { $0.request.id == requestID }) {
            queue[idx].request = queue[idx].request.withTerminalWindow(terminalWindow)
            await notifyObservers()
            return
        }
        if let hIdx = history.firstIndex(where: { $0.id == requestID }) {
            let old = history[hIdx]
            history[hIdx] = AuditLogEntry(
                id: old.id,
                timestamp: old.timestamp,
                outcome: old.outcome,
                keyName: old.keyName,
                payloadBadge: old.payloadBadge,
                overviewText: old.overviewText,
                callerKind: old.callerKind,
                sessionID: old.sessionID,
                terminalWindow: terminalWindow,
                peerLabel: old.peerLabel,
                reasonSummary: old.reasonSummary,
                contextLinkURL: old.contextLinkURL,
                sessionLinkURL: old.sessionLinkURL,
                blastRadiusSummary: old.blastRadiusSummary
            )
            await notifyObservers()
        }
    }

    private func enrichBlastRadius(requestID: UUID, report: BlastRadiusReport) async {
        let now = clock()
        let summary = report.summaryLine
        try? outboxStore?.updateBlastRadius(id: requestID, summary: summary, json: "", at: now)
        if let idx = queue.firstIndex(where: { $0.request.id == requestID }) {
            let currentRequest = queue[idx].request
            let (updatedReason, updatedLink) = PeerProcessInspector.refreshReasonAndLink(
                workingDirectory: currentRequest.workingDirectory,
                commandSummary: currentRequest.commandSummary,
                sessionLinkURL: currentRequest.sessionLinkURL,
                existingReason: currentRequest.reasonSummary,
                existingContextLink: currentRequest.contextLinkURL,
                blastRadius: report
            )
            queue[idx].request = currentRequest.withRefreshedMetadata(
                terminalWindow: currentRequest.terminalWindow,
                reasonSummary: updatedReason,
                contextLinkURL: updatedLink,
                blastRadius: report
            )
            try? outboxStore?.updateReasonContext(
                id: requestID,
                reasonSummary: updatedReason,
                contextLinkURL: updatedLink,
                terminalWindow: currentRequest.terminalWindow,
                at: now
            )
            await notifyObservers()
            return
        }
        if let hIdx = history.firstIndex(where: { $0.id == requestID }) {
            let old = history[hIdx]
            history[hIdx] = AuditLogEntry(
                id: old.id,
                timestamp: old.timestamp,
                outcome: old.outcome,
                keyName: old.keyName,
                payloadBadge: old.payloadBadge,
                overviewText: old.overviewText,
                callerKind: old.callerKind,
                sessionID: old.sessionID,
                terminalWindow: old.terminalWindow,
                peerLabel: old.peerLabel,
                reasonSummary: old.reasonSummary,
                contextLinkURL: old.contextLinkURL,
                sessionLinkURL: old.sessionLinkURL,
                blastRadiusSummary: summary
            )
            await notifyObservers()
        }
    }

    private func performHardwareSignOffActor(
        keyId: UUID,
        payload: Data,
        authToken: (any AuthSessionToken)?
    ) async throws -> Data {
        let signerRef = self.signer
        let queueRef = self.hardwareSignQueue
        return try await withCheckedThrowingContinuation { continuation in
            queueRef.async {
                do {
                    let sig = try signerRef.sign(keyId: keyId, payload: payload, authToken: authToken)
                    continuation.resume(returning: sig)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func markResolved(_ id: UUID) {
        preCancelledIDs.remove(id)
        if resolvedIDsSet.insert(id).inserted {
            resolvedIDsOrder.append(id)
            if resolvedIDsOrder.count > maxHistoryEntries * 4 {
                let evicted = resolvedIDsOrder.removeFirst()
                resolvedIDsSet.remove(evicted)
            }
        }
    }

    private func makeOutboxRecord(
        from req: PendingSignRequest,
        status: OutboxStatus,
        at now: Date,
        failureReason: String? = nil
    ) -> OutboxRecord {
        OutboxRecord(
            id: req.id,
            status: status,
            keyId: req.keyId,
            keyName: req.keyName,
            keyFingerprint: req.keyFingerprint,
            keyPolicy: req.approvalPolicy,
            summaryTitle: req.payloadSummary.badgeTitle,
            summaryDetail: req.payloadSummary.detailText,
            commandSummary: req.commandSummary,
            workingDirectory: req.workingDirectory,
            sessionID: req.sessionID,
            terminalWindow: req.terminalWindow,
            callerKind: req.callerKind,
            peerPID: req.peer.pid,
            peerLabel: req.peer.displayLabel,
            reasonSummary: req.reasonSummary,
            contextLinkURL: req.contextLinkURL,
            sessionLinkURL: req.sessionLinkURL,
            blastRadiusSummary: req.blastRadius.summaryLine,
            blastRadiusJSON: "",
            createdAt: req.createdAt,
            updatedAt: now,
            failureReason: failureReason
        )
    }

    private func recordHistory(from req: PendingSignRequest, outcome: DecisionOutcome, at now: Date) {
        let item = AuditLogEntry(
            id: req.id,
            timestamp: now,
            outcome: outcome,
            keyName: req.keyName,
            payloadBadge: req.payloadSummary.badgeTitle,
            overviewText: req.overviewLine,
            callerKind: req.callerKind,
            sessionID: req.sessionID,
            terminalWindow: req.terminalWindow,
            peerLabel: req.peer.displayLabel,
            reasonSummary: req.reasonSummary,
            contextLinkURL: req.contextLinkURL,
            sessionLinkURL: req.sessionLinkURL,
            blastRadiusSummary: req.blastRadius.summaryLine
        )
        history.insert(item, at: 0)
        if history.count > maxHistoryEntries {
            history.removeLast(history.count - maxHistoryEntries)
        }
    }

    private func notifyObservers() async {
        let snap = await snapshot()
        if let outboxStore {
            let now = clock()
            let pendingRecords = snap.pending.map { makeOutboxRecord(from: $0, status: .enqueued, at: now) }
            outboxStore.writePendingSummarySnapshot(pendingRecords)
        }
        for handler in observers.values {
            handler(snap)
        }
    }
}
