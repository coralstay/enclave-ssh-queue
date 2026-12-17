// ---
// title: SSHAgentProtocol
// description: OpenSSH 에이전트 요청·응답 코덱 및 서명 페이로드(SSHSIG·SSH 사용자 인증) 읽기 전용 요약 파서
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 대기열 UI에서 사용자가 마우스로 승인하기 전에 요청이 Git 커밋 서명(SSHSIG)인지 SSH 서버 인증인지 명확히 식별하고,
//   미지원 쓰기 명령(외부 소프트웨어 키 주입 등)을 기본 거부(Fail-Closed)해야 한다.
// [동작] decodeRequest()로 OpenSSH 요청을 파싱하고 encodeResponse()로 응답을 직렬화하며 SSHPayloadInspector로 페이로드 의도를 요약한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 프로토콜 왕복 테스트와 페이로드 분류 테스트로 검증한다.
// [한계] 페이로드 요약은 OpenSSH PROTOCOL.sshsig 및 RFC 4252 userauth 형식만 구조화하며, 알 수 없는 형식은 바이트 길이만 표시한다.

import Foundation

public enum SSHAgentOpcode: UInt8, Sendable {
    case failure = 5
    case success = 6
    case requestIdentities = 11
    case identitiesAnswer = 12
    case signRequest = 13
    case signResponse = 14
}

public struct SSHPublicIdentity: Equatable, Sendable {
    public let keyBlob: Data
    public let comment: String

    public init(keyBlob: Data, comment: String) {
        self.keyBlob = keyBlob
        self.comment = comment
    }
}

public enum SSHAgentRequest: Equatable, Sendable {
    case requestIdentities
    case signRequest(keyBlob: Data, data: Data, flags: UInt32)
    case unsupported(opcode: UInt8)
}

public enum SSHAgentResponse: Equatable, Sendable {
    case failure
    case identities([SSHPublicIdentity])
    case signResponse(signatureBlob: Data)
}

public enum SSHSignPayloadSummary: Equatable, Sendable {
    case sshUserAuth(username: String, service: String, algorithm: String)
    case gitOrSSHSig(namespace: String, hashAlgorithm: String)
    case preConnectGate(host: String, remoteCommand: String)
    case unknown(byteCount: Int)

    public var badgeTitle: String {
        switch self {
        case let .sshUserAuth(username, _, _):
            return "SSH 인증 (\(username))"
        case let .gitOrSSHSig(namespace, _):
            return "SSHSIG 서명 (\(namespace))"
        case let .preConnectGate(host, _):
            return host.isEmpty ? "Git 원격 연결 (무제한 대기)" : "Git 연결 (\(host))"
        case let .unknown(byteCount):
            return "서명 요청 (\(byteCount)B)"
        }
    }

    public var detailText: String {
        switch self {
        case let .sshUserAuth(username, service, algorithm):
            return "사용자 \(username) · \(service) · \(algorithm)"
        case let .gitOrSSHSig(namespace, hashAlgorithm):
            return "네임스페이스 \(namespace) · 해시 \(hashAlgorithm)"
        case let .preConnectGate(host, remoteCommand):
            if !host.isEmpty && !remoteCommand.isEmpty {
                return "\(host) · \(remoteCommand)"
            }
            return !remoteCommand.isEmpty ? remoteCommand : (host.isEmpty ? "연결 전 승인 대기" : host)
        case let .unknown(byteCount):
            return "비표준 페이로드 \(byteCount) 바이트"
        }
    }
}

public enum SSHAgentCodec {
    public static func decodeRequest(_ payload: Data) throws -> SSHAgentRequest {
        var reader = SSHBufferReader(payload)
        let opcodeByte = try reader.readUInt8()
        guard let opcode = SSHAgentOpcode(rawValue: opcodeByte) else {
            return .unsupported(opcode: opcodeByte)
        }
        switch opcode {
        case .requestIdentities:
            return .requestIdentities
        case .signRequest:
            let keyBlob = try reader.readBytes()
            let data = try reader.readBytes()
            let flags = try reader.readUInt32()
            return .signRequest(keyBlob: keyBlob, data: data, flags: flags)
        case .failure, .success, .identitiesAnswer, .signResponse:
            return .unsupported(opcode: opcodeByte)
        }
    }

    public static func encodeResponse(_ response: SSHAgentResponse) throws -> Data {
        var writer = SSHBufferWriter()
        switch response {
        case .failure:
            writer.writeUInt8(SSHAgentOpcode.failure.rawValue)
        case let .identities(items):
            writer.writeUInt8(SSHAgentOpcode.identitiesAnswer.rawValue)
            writer.writeUInt32(UInt32(items.count))
            for item in items {
                try writer.writeBytes(item.keyBlob)
                try writer.writeString(item.comment)
            }
        case let .signResponse(signatureBlob):
            writer.writeUInt8(SSHAgentOpcode.signResponse.rawValue)
            try writer.writeBytes(signatureBlob)
        }
        return writer.data
    }
}

public enum SSHPayloadInspector {
    private static let sshSigMagic = Data("SSHSIG".utf8)
    private static let sshMsgUserAuthRequest: UInt8 = 50

    public static func inspect(_ payload: Data) -> SSHSignPayloadSummary {
        if let sigSummary = parseSSHSig(payload) {
            return sigSummary
        }
        if let authSummary = parseSSHUserAuth(payload) {
            return authSummary
        }
        return .unknown(byteCount: payload.count)
    }

    private static func parseSSHSig(_ payload: Data) -> SSHSignPayloadSummary? {
        guard payload.starts(with: sshSigMagic) else { return nil }
        var reader = SSHBufferReader(payload)
        do {
            _ = try reader.readFixedBytes(6)
            let namespace = try reader.readString()
            _ = try reader.readBytes() // reserved
            let hashAlgorithm = try reader.readString()
            _ = try reader.readBytes() // H(message)
            return .gitOrSSHSig(namespace: namespace, hashAlgorithm: hashAlgorithm)
        } catch {
            return nil
        }
    }

    private static func parseSSHUserAuth(_ payload: Data) -> SSHSignPayloadSummary? {
        var reader = SSHBufferReader(payload)
        do {
            _ = try reader.readBytes() // session_id
            let msgType = try reader.readUInt8()
            guard msgType == sshMsgUserAuthRequest else { return nil }
            let username = try reader.readString()
            let service = try reader.readString()
            let method = try reader.readString()
            guard method == "publickey" else { return nil }
            let hasSignature = try reader.readUInt8()
            guard hasSignature == 1 else { return nil }
            let algorithm = try reader.readString()
            _ = try reader.readBytes() // public key blob
            return .sshUserAuth(username: username, service: service, algorithm: algorithm)
        } catch {
            return nil
        }
    }
}
