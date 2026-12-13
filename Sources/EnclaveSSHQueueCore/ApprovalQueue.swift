// ---
// title: ApprovalQueue
// description: SSH 서명 요청 FIFO 승인 대기열, 피어 연결 끊김 자동 회수, 감사 이력 및 잠금 세션 연동 코디네이터
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] SSH 서명 요청이 들어올 때 Touch ID를 자동 팝업하지 않고 대기열에 안전하게 적재한 뒤,
//   사용자가 잠금 해제 후 마우스 클릭으로 개별·일괄 승인하거나 거절할 수 있게 하고, 끊긴 클라이언트는 즉시 회수해야 한다.
// [동작] ApprovalQueueCoordinator 액터가 대기 요청과 continuation을 관리하며 승인 시 HardwareKeySigner로 서명해 응답한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 다중 동시 요청, 선택 승인·거절, 잠금 상태 거부, 피어 이탈 회수를 검증한다.
// [한계] 동시 대기 요청 상한 64건, 최근 감사 이력 100건으로 메모리를 고정한다.

import Foundation

public struct PeerProcessInfo: Equatable, Sendable {
    public let pid: Int32
    public let executableName: String
    public let executablePath: String
    public let parentSummary: String

    public init(
        pid: Int32,
        executableName: String,
        executablePath: String,
        parentSummary: String = ""
    ) {
        self.pid = pid
        self.executableName = executableName
        self.executablePath = executablePath
        self.parentSummary = parentSummary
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
    public let requiresBiometry: Bool
    public let createdAt: Date

    public init(
        id: UUID,
        name: String,
        fingerprint: String,
        publicKeyBlob: Data,
        publicKeyOpenSSH: String,
        requiresBiometry: Bool,
        createdAt: Date
    ) {
        self.id = id
        self.name = name
        self.fingerprint = fingerprint
        self.publicKeyBlob = publicKeyBlob
        self.publicKeyOpenSSH = publicKeyOpenSSH
        self.requiresBiometry = requiresBiometry
        self.createdAt = createdAt
    }
}

public protocol HardwareKeySigner: Sendable {
    func listIdentities() -> [SSHPublicIdentity]
    func listKeys() -> [ManagedKeyMetadata]
    func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata?
    func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data
}

public struct PendingSignRequest: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let keyId: UUID
    public let keyName: String
    public let keyFingerprint: String
    public let requiresBiometry: Bool
    public let payloadSummary: SSHSignPayloadSummary
    public let peer: PeerProcessInfo
    public let createdAt: Date

    public init(
        id: UUID,
        keyId: UUID,
        keyName: String,
        keyFingerprint: String,
        requiresBiometry: Bool,
        payloadSummary: SSHSignPayloadSummary,
        peer: PeerProcessInfo,
        createdAt: Date
    ) {
        self.id = id
        self.keyId = keyId
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.requiresBiometry = requiresBiometry
        self.payloadSummary = payloadSummary
        self.peer = peer
        self.createdAt = createdAt
    }
}

public enum DecisionOutcome: Equatable, Sendable {
    case approved
    case rejected
    case clientDisconnected
    case signingFailed(String)

    public var label: String {
        switch self {
        case .approved:
            return "승인됨"
        case .rejected:
            return "거절됨"
        case .clientDisconnected:
            return "클라이언트 종료"
        case let .signingFailed(message):
            return "서명 실패: \(message)"
        }
    }
}

public struct AuditLogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let outcome: DecisionOutcome
    public let keyName: String
    public let payloadBadge: String
    public let peerLabel: String

    public init(
        id: UUID = UUID(),
        timestamp: Date,
        outcome: DecisionOutcome,
        keyName: String,
        payloadBadge: String,
        peerLabel: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.outcome = outcome
        self.keyName = keyName
        self.payloadBadge = payloadBadge
        self.peerLabel = peerLabel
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

    private struct QueuedEntry {
        let request: PendingSignRequest
        let payload: Data
        let continuation: CheckedContinuation<SSHAgentResponse, Never>
    }

    private let signer: any HardwareKeySigner
    private let unlockSession: UnlockSessionManager
    private let maxPendingRequests: Int
    private let maxHistoryEntries: Int
    private let clock: @Sendable () -> Date

    private var queue: [QueuedEntry] = []
    private var preCancelledIDs: Set<UUID> = []
    private var history: [AuditLogEntry] = []
    private var observers: [UUID: @Sendable (QueueSnapshot) -> Void] = [:]

    public init(
        signer: any HardwareKeySigner,
        unlockSession: UnlockSessionManager,
        maxPendingRequests: Int = ApprovalQueueCoordinator.defaultMaxPendingRequests,
        maxHistoryEntries: Int = ApprovalQueueCoordinator.defaultMaxHistoryEntries,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.signer = signer
        self.unlockSession = unlockSession
        self.maxPendingRequests = maxPendingRequests
        self.maxHistoryEntries = maxHistoryEntries
        self.clock = clock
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
        let unlockState = await unlockSession.state()
        return QueueSnapshot(
            pending: queue.map(\.request),
            recentHistory: history,
            unlockState: unlockState
        )
    }

    public func unlock(duration: TimeInterval) async throws -> UnlockSessionState {
        let state = try await unlockSession.unlock(duration: duration)
        await notifyObservers()
        return state
    }

    public func lockNow() async {
        await unlockSession.lockNow()
        await notifyObservers()
    }

    /// Suspends the caller until the user approves, rejects, or the peer disconnects.
    public func enqueueSignRequest(
        requestID: UUID = UUID(),
        keyBlob: Data,
        payload: Data,
        peer: PeerProcessInfo
    ) async -> SSHAgentResponse {
        guard let key = signer.lookupKey(publicKeyBlob: keyBlob) else {
            return .failure
        }
        guard queue.count < maxPendingRequests else {
            recordHistory(
                outcome: .signingFailed("대기열 상한(\(maxPendingRequests)) 초과"),
                keyName: key.name,
                payloadBadge: SSHPayloadInspector.inspect(payload).badgeTitle,
                peerLabel: peer.displayLabel
            )
            await notifyObservers()
            return .failure
        }

        let summary = SSHPayloadInspector.inspect(payload)
        let pendingRequest = PendingSignRequest(
            id: requestID,
            keyId: key.id,
            keyName: key.name,
            keyFingerprint: key.fingerprint,
            requiresBiometry: key.requiresBiometry,
            payloadSummary: summary,
            peer: peer,
            createdAt: clock()
        )

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled || preCancelledIDs.remove(requestID) != nil {
                    continuation.resume(returning: .failure)
                    recordHistory(
                        outcome: .clientDisconnected,
                        keyName: key.name,
                        payloadBadge: summary.badgeTitle,
                        peerLabel: peer.displayLabel
                    )
                    Task { await self.notifyObservers() }
                    return
                }
                let entry = QueuedEntry(
                    request: pendingRequest,
                    payload: payload,
                    continuation: continuation
                )
                queue.append(entry)
                Task { await self.notifyObservers() }
            }
        } onCancel: {
            Task { await self.cancelDisconnectedRequest(id: requestID) }
        }
    }

    public func approve(requestID: UUID) async -> Result<Void, ApprovalError> {
        guard let index = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return .failure(.requestNotFound(requestID))
        }
        let entry = queue[index]

        var token: (any AuthSessionToken)?
        if entry.request.requiresBiometry {
            guard let valid = await unlockSession.validToken() else {
                await notifyObservers()
                return .failure(.sessionLocked)
            }
            token = valid
        }

        // Remove before signing so no duplicate clicks can ever resume the continuation twice.
        queue.remove(at: index)

        do {
            let signatureBlob = try signer.sign(
                keyId: entry.request.keyId,
                payload: entry.payload,
                authToken: token
            )
            entry.continuation.resume(returning: .signResponse(signatureBlob: signatureBlob))
            recordHistory(
                outcome: .approved,
                keyName: entry.request.keyName,
                payloadBadge: entry.request.payloadSummary.badgeTitle,
                peerLabel: entry.request.peer.displayLabel
            )
            await notifyObservers()
            return .success(())
        } catch {
            let message = error.localizedDescription
            entry.continuation.resume(returning: .failure)
            recordHistory(
                outcome: .signingFailed(message),
                keyName: entry.request.keyName,
                payloadBadge: entry.request.payloadSummary.badgeTitle,
                peerLabel: entry.request.peer.displayLabel
            )
            await notifyObservers()
            return .failure(.signingFailed(message))
        }
    }

    public func reject(requestID: UUID) async {
        guard let index = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return
        }
        let entry = queue.remove(at: index)
        entry.continuation.resume(returning: .failure)
        recordHistory(
            outcome: .rejected,
            keyName: entry.request.keyName,
            payloadBadge: entry.request.payloadSummary.badgeTitle,
            peerLabel: entry.request.peer.displayLabel
        )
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

    public func cancelDisconnectedRequest(id: UUID) async {
        guard let index = queue.firstIndex(where: { $0.request.id == id }) else {
            // Remember cancellation if it raced ahead of enqueue continuation registration.
            preCancelledIDs.insert(id)
            if preCancelledIDs.count > maxPendingRequests * 2 {
                preCancelledIDs.removeAll()
            }
            return
        }
        let entry = queue.remove(at: index)
        entry.continuation.resume(returning: .failure)
        recordHistory(
            outcome: .clientDisconnected,
            keyName: entry.request.keyName,
            payloadBadge: entry.request.payloadSummary.badgeTitle,
            peerLabel: entry.request.peer.displayLabel
        )
        await notifyObservers()
    }

    private func recordHistory(
        outcome: DecisionOutcome,
        keyName: String,
        payloadBadge: String,
        peerLabel: String
    ) {
        let item = AuditLogEntry(
            timestamp: clock(),
            outcome: outcome,
            keyName: keyName,
            payloadBadge: payloadBadge,
            peerLabel: peerLabel
        )
        history.insert(item, at: 0)
        if history.count > maxHistoryEntries {
            history.removeLast(history.count - maxHistoryEntries)
        }
    }

    private func notifyObservers() async {
        let snap = await snapshot()
        for handler in observers.values {
            handler(snap)
        }
    }
}
