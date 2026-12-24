// ---
// title: PeerSessionContext
// description: 피어 프로세스 세션 컨텍스트 데이터 모델 및 iTerm2 자동화 회로 차단기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] 피어 프로세스 검사 결과 구조체와 iTerm2 AppleScript 실패 시 재시도를 억제하는 회로 차단기를
//   커널 검사기에서 분리하고 수동 NSLock 잠금을 OSAllocatedUnfairLock 기반으로 대체한다.
// [동작] PeerSessionContext 불변 모델과 연속 2회 실패 시 5분간 자동화 조회를 건너뛰는 Sendable 회로 차단기를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 피어 세션 및 사유 컨텍스트 테스트와 Swift 6 동시성 컴파일로 검증한다.
// [한계] 회로 차단기 상태는 프로세스 메모리에만 유지되며 재시작 시 초기화된다.

import Foundation

public struct PeerSessionContext: Equatable, Sendable {
    public let callerKind: String
    public let sessionID: String
    public let terminalWindow: String
    public let workingDirectory: String
    public let gitBranch: String
    public let commandSummary: String
    public let itermSessionUUID: String?
    public let ttyName: String
    public let reasonSummary: String
    public let contextLinkURL: String
    public let sessionLinkURL: String

    public init(
        callerKind: String = "로컬 프로세스",
        sessionID: String = "",
        terminalWindow: String = "",
        workingDirectory: String = "",
        gitBranch: String = "",
        commandSummary: String = "",
        itermSessionUUID: String? = nil,
        ttyName: String = "",
        reasonSummary: String = "",
        contextLinkURL: String = "",
        sessionLinkURL: String = ""
    ) {
        self.callerKind = callerKind
        self.sessionID = sessionID
        self.terminalWindow = terminalWindow
        self.workingDirectory = workingDirectory
        self.gitBranch = gitBranch
        self.commandSummary = commandSummary
        self.itermSessionUUID = itermSessionUUID
        self.ttyName = ttyName
        self.reasonSummary = reasonSummary
        self.contextLinkURL = contextLinkURL
        self.sessionLinkURL = sessionLinkURL
    }
}

internal struct ITermTitleCircuitBreaker: Sendable {
    private struct CircuitState: Sendable {
        var consecutiveFailures: Int = 0
        var openUntil: Date = .distantPast
    }

    internal static let shared = ITermTitleCircuitBreaker()
    private let stateBox = LockedValueBox(CircuitState())

    internal var isTripped: Bool {
        let now = Date()
        return stateBox.withLock { state in
            now < state.openUntil
        }
    }

    internal func recordFailure() {
        let backoffUntil = Date().addingTimeInterval(300)
        stateBox.withLock { state in
            state.consecutiveFailures += 1
            if state.consecutiveFailures >= 2 {
                state.openUntil = backoffUntil
            }
        }
    }

    internal func recordSuccess() {
        stateBox.withLock { state in
            state.consecutiveFailures = 0
            state.openUntil = .distantPast
        }
    }
}
