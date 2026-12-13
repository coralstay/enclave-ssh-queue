// ---
// title: SSHAgentFraming
// description: OpenSSH 에이전트 4바이트 길이 접두 스트림 프레임 누적기 (short read 분할 전송 및 메모리 상한 방어)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] SOCK_STREAM 위에서 OpenSSH가 4바이트 길이 헤더와 본문을 별도 write()로 보낼 때 단발 read()에 의존하면
//   프레임이 절단되어 서명 요청이 유실된다(troubleshooting-1). 바이트 스트림 누적과 상한 검증으로 이를 원천 차단한다.
// [동작] append()로 임의 크기의 수신 조각을 버퍼에 쌓고, nextFrame()이 4바이트 헤더와 본문이 모두 도착했을 때만 완전 프레임을 꺼낸다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 1바이트 분할, 4+N 분할, 다중 연속 프레임, 상한 초과 거부 테스트로 검증한다.
// [한계] 단일 프레임 상한 256 KiB, 누적 버퍼 상한 512 KiB를 초과하는 비정상 클라이언트는 즉시 오류로 연결을 끊는다.

import Foundation

public enum SSHAgentFramingError: Error, Equatable, Sendable {
    case emptyFrame
    case frameTooLarge(Int)
    case bufferLimitExceeded(Int)
}

public struct SSHAgentFrameBuffer: Sendable {
    public static let defaultMaxFrameBytes = 256 * 1024
    public static let defaultMaxBufferBytes = 512 * 1024

    public let maxFrameBytes: Int
    public let maxBufferBytes: Int
    private var storage = Data()

    public init(
        maxFrameBytes: Int = SSHAgentFrameBuffer.defaultMaxFrameBytes,
        maxBufferBytes: Int = SSHAgentFrameBuffer.defaultMaxBufferBytes
    ) {
        self.maxFrameBytes = maxFrameBytes
        self.maxBufferBytes = maxBufferBytes
    }

    public var bufferedBytes: Int {
        storage.count
    }

    public mutating func append(_ chunk: Data) throws {
        guard !chunk.isEmpty else { return }
        let nextCount = storage.count + chunk.count
        guard nextCount <= maxBufferBytes else {
            throw SSHAgentFramingError.bufferLimitExceeded(nextCount)
        }
        storage.append(chunk)
    }

    /// Extracts one complete payload frame if available, preserving trailing bytes for subsequent frames.
    public mutating func nextFrame() throws -> Data? {
        guard storage.count >= 4 else {
            return nil
        }
        let header = storage.prefix(4)
        let length = header.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let frameLength = Int(length)

        guard frameLength > 0 else {
            throw SSHAgentFramingError.emptyFrame
        }
        guard frameLength <= maxFrameBytes else {
            throw SSHAgentFramingError.frameTooLarge(frameLength)
        }

        let totalNeeded = 4 + frameLength
        guard storage.count >= totalNeeded else {
            return nil
        }

        let payloadStart = storage.index(storage.startIndex, offsetBy: 4)
        let payloadEnd = storage.index(payloadStart, offsetBy: frameLength)
        let payload = Data(storage[payloadStart ..< payloadEnd])
        storage.removeSubrange(storage.startIndex ..< payloadEnd)
        return payload
    }

    public static func encodeFrame(_ payload: Data, maxFrameBytes: Int = defaultMaxFrameBytes) throws -> Data {
        guard !payload.isEmpty else {
            throw SSHAgentFramingError.emptyFrame
        }
        guard payload.count <= maxFrameBytes else {
            throw SSHAgentFramingError.frameTooLarge(payload.count)
        }
        var writer = SSHBufferWriter()
        try writer.writeBytes(payload)
        return writer.data
    }
}
