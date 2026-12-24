// ---
// title: GateProtocolModels
// description: Git 연결 전 승인 게이트(gate.sock) 요청·응답·결정 데이터 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] gate.sock 클라이언트와 서버가 공유하는 JSON 라인 프로토콜 계약을
//   소켓 서버·클라이언트 실행 코드에서 분리해 독립적으로 유지한다.
// [동작] GateDecision, GateClientRequest, GateServerReply Codable·Sendable 모델을 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 게이트 프로토콜 왕복 테스트로 검증한다.
// [한계] 단일 로컬 호스트 UNIX 도메인 소켓 JSON 라인 교환용 계약이다.

import Foundation

public enum GateDecision: String, Codable, Equatable, Sendable {
    case approved
    case rejected
    case splitRequested = "split_requested"
    case bypass
    case error
}

public struct GateClientRequest: Codable, Equatable, Sendable {
    public let sshArgs: [String]
    public let hostSummary: String
    public let remoteCommand: String

    public init(sshArgs: [String], hostSummary: String, remoteCommand: String) {
        self.sshArgs = sshArgs
        self.hostSummary = hostSummary
        self.remoteCommand = remoteCommand
    }
}

public struct GateServerReply: Codable, Equatable, Sendable {
    public let decision: GateDecision
    public let message: String

    public init(decision: GateDecision, message: String = "") {
        self.decision = decision
        self.message = message
    }
}
