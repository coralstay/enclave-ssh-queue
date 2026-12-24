// ---
// title: OutboxModels
// description: 영속 트랜잭션 아웃박스 상태·레코드·SQLite 오류 공용 데이터 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] OutboxStore의 영속 상태 열거형, 아웃박스 레코드 구조체, 오류 타입을
//   SQLite3 트랜잭션 구현과 분리해 데이터 스키마를 한눈에 확인할 수 있게 한다.
// [동작] Codable·Sendable OutboxStatus, OutboxRecord 및 OutboxStoreError를 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 아웃박스 상태 전이 및 영속성 테스트로 검증한다.
// [한계] 모델 정의만 담당하며 실제 SQLite3 영속화와 스냅샷 저장은 OutboxStore가 수행한다.

import Foundation

public enum OutboxStatus: String, Codable, Equatable, Sendable {
    case enqueued = "ENQUEUED"
    case signing = "SIGNING"
    case approved = "APPROVED"
    case autoApproved = "AUTO_APPROVED"
    case rejected = "REJECTED"
    case splitRequested = "SPLIT_REQUESTED"
    case disconnected = "DISCONNECTED"
    case failed = "FAILED"
    case abortedOnRestart = "ABORTED_ON_RESTART"

    public var label: String {
        switch self {
        case .enqueued: return "대기 중"
        case .signing: return "서명 중"
        case .approved: return "승인됨"
        case .autoApproved: return "자동 승인(AI)"
        case .rejected: return "거절됨"
        case .splitRequested: return "분할 요청됨"
        case .disconnected: return "클라이언트 종료"
        case .failed: return "서명 실패"
        case .abortedOnRestart: return "재시작 회수"
        }
    }
}

public struct OutboxRecord: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let status: OutboxStatus
    public let keyId: UUID
    public let keyName: String
    public let keyFingerprint: String
    public let keyPolicy: KeyApprovalPolicy
    public let summaryTitle: String
    public let summaryDetail: String
    public let commandSummary: String
    public let workingDirectory: String
    public let sessionID: String
    public let terminalWindow: String
    public let callerKind: String
    public let peerPID: Int32
    public let peerLabel: String
    public let reasonSummary: String
    public let contextLinkURL: String
    public let sessionLinkURL: String
    public let blastRadiusSummary: String
    public let blastRadiusJSON: String
    public let createdAt: Date
    public let updatedAt: Date
    public let failureReason: String?

    public init(
        id: UUID,
        status: OutboxStatus,
        keyId: UUID,
        keyName: String,
        keyFingerprint: String,
        keyPolicy: KeyApprovalPolicy,
        summaryTitle: String,
        summaryDetail: String,
        commandSummary: String,
        workingDirectory: String,
        sessionID: String,
        terminalWindow: String,
        callerKind: String,
        peerPID: Int32,
        peerLabel: String,
        reasonSummary: String = "",
        contextLinkURL: String = "",
        sessionLinkURL: String = "",
        blastRadiusSummary: String = "",
        blastRadiusJSON: String = "",
        createdAt: Date,
        updatedAt: Date,
        failureReason: String? = nil
    ) {
        self.id = id
        self.status = status
        self.keyId = keyId
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.keyPolicy = keyPolicy
        self.summaryTitle = summaryTitle
        self.summaryDetail = summaryDetail
        self.commandSummary = commandSummary
        self.workingDirectory = workingDirectory
        self.sessionID = sessionID
        self.terminalWindow = terminalWindow
        self.callerKind = callerKind
        self.peerPID = peerPID
        self.peerLabel = peerLabel
        self.reasonSummary = reasonSummary
        self.contextLinkURL = contextLinkURL
        self.sessionLinkURL = sessionLinkURL
        self.blastRadiusSummary = blastRadiusSummary
        self.blastRadiusJSON = blastRadiusJSON
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.failureReason = failureReason
    }
}

public enum OutboxStoreError: Error, LocalizedError, Sendable {
    case openFailed(String)
    case statementFailed(String)

    public var errorDescription: String? {
        switch self {
        case let .openFailed(detail):
            return "아웃박스 SQLite 열기 실패: \(detail)"
        case let .statementFailed(detail):
            return "아웃박스 SQLite 실행 실패: \(detail)"
        }
    }
}
