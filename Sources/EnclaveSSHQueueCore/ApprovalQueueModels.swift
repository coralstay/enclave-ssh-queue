// ---
// title: ApprovalQueueModels
// description: SSH 승인 대기열·피어 프로세스·키 메타데이터·감사 이력·스냅샷 공용 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] ApprovalQueueCoordinator의 상태 모델(요청·결과·감사 항목·스냅샷·오류·서명자 프로토콜)을
//   액터 상태 머신 구현과 분리해 데이터 계약 가독성과 유지보수성을 높인다.
// [동작] CLI·메뉴바 UI·아웃박스 저장소가 공유하는 Sendable 불변 값 타입과 변환 메서드를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 대기열·아웃박스·동시성 테스트 스위트로 검증한다.
// [한계] 값 타입 계약 정의만 담당하며 승인 전이와 하드웨어 서명 실행은 ApprovalQueueCoordinator가 수행한다.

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

    public var remoteOperationAssessment: RemoteGitOperationAssessment {
        RemoteGitOperationClassifier.classify(
            payloadSummary: payloadSummary,
            commandSummary: commandSummary,
            gitBranch: peer.sessionContext.gitBranch
        )
    }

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
    case splitRequested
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
        case .splitRequested:
            return "분할 요청됨"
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
        case .splitRequested: return .splitRequested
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
    public let totalHistoryCount: Int
    public let unlockState: UnlockSessionState

    public init(
        pending: [PendingSignRequest],
        recentHistory: [AuditLogEntry],
        totalHistoryCount: Int? = nil,
        unlockState: UnlockSessionState
    ) {
        self.pending = pending
        self.recentHistory = recentHistory
        self.totalHistoryCount = totalHistoryCount ?? recentHistory.count
        self.unlockState = unlockState
    }
}

public enum AuditRetentionParseError: Error, Equatable, LocalizedError, Sendable {
    case invalidRetentionDays(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidRetentionDays(rawValue):
            return "감사 로그 보존 기간은 0 이상의 정수 일수여야 합니다 (0 = 자동 삭제 비활성화): \(rawValue)"
        }
    }
}

public enum AuditLogCalendarWindow {
    public static let retentionDaysEnvironmentKey = "ENCLAVE_SSH_QUEUE_AUDIT_RETENTION_DAYS"

    public static func dayBounds(
        containing referenceDate: Date,
        calendar: Calendar = .current
    ) -> (startInclusive: Date, endExclusive: Date) {
        let startOfDay = calendar.startOfDay(for: referenceDate)
        let nextDayStart = calendar.date(byAdding: .day, value: 1, to: startOfDay)
            ?? startOfDay.addingTimeInterval(86_400)
        return (startOfDay, nextDayStart)
    }

    public static func formatLocalDay(_ date: Date, calendar: Calendar = .current) -> String {
        let components = calendar.dateComponents([.year, .month, .day], from: date)
        let year = components.year ?? 1970
        let month = components.month ?? 1
        let day = components.day ?? 1
        return String(format: "%04d-%02d-%02d", year, month, day)
    }

    public static func parseLocalDay(_ isoDayString: String, calendar: Calendar = .current) -> Date? {
        let trimmed = isoDayString.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "-")
        guard parts.count == 3,
              parts[0].count == 4, parts[1].count == 2, parts[2].count == 2,
              let year = Int(parts[0]),
              let month = Int(parts[1]),
              let day = Int(parts[2]),
              (1 ... 12).contains(month),
              (1 ... 31).contains(day)
        else { return nil }
        var components = DateComponents()
        components.calendar = calendar
        components.timeZone = calendar.timeZone
        components.year = year
        components.month = month
        components.day = day
        components.hour = 0
        components.minute = 0
        components.second = 0
        guard let candidate = calendar.date(from: components) else { return nil }
        return formatLocalDay(candidate, calendar: calendar) == trimmed ? candidate : nil
    }

    public static func resolveRetentionDays(
        cliOption: String?,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Result<Int, AuditRetentionParseError> {
        let rawCandidate = cliOption ?? environment[retentionDaysEnvironmentKey]
        guard let rawValue = rawCandidate?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawValue.isEmpty
        else {
            return .success(OutboxStore.defaultAuditRetentionDays)
        }
        guard let parsedDays = Int(rawValue), parsedDays >= 0 else {
            return .failure(.invalidRetentionDays(rawValue))
        }
        return .success(parsedDays)
    }
}

public enum ApprovalError: Error, Equatable, Sendable {
    case requestNotFound(UUID)
    case sessionLocked
    case signingFailed(String)
}
