// ---
// title: UnixDomainSocketSupport
// description: POSIX AF_UNIX 소켓 바인딩·권한 설정·스테일 소켓 정리·self-pipe 깨우기 공용 유틸리티
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] SSHAgentSocketServer와 PreConnectGateServer에 중복되어 있던 AF_UNIX 바인딩·스테일 소켓 검사·
//   완전 쓰기·self-pipe WakePipeSignal 구현을 단일 모듈로 응집하고 수동 비검사 동시성 선언을 제거한다.
// [동작] 0600 권한 소켓 바인딩, EINTR 재시도 완전 쓰기, LockedValueBox 기반 WakePipeSignal과 피어 이탈 검사를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 OpenSSH 에이전트·게이트 소켓 종단간 테스트로 검증한다.
// [한계] macOS Darwin POSIX AF_UNIX 소켓 경로 길이 제한(103바이트) 이내 경로만 허용한다.

import Darwin
import Foundation

public enum SocketServerError: Error, LocalizedError, Sendable {
    case socketPathTooLong(Int)
    case alreadyRunning(String)
    case pathIsNotSocket(String)
    case syscallFailed(String, Int32)

    public var errorDescription: String? {
        switch self {
        case let .socketPathTooLong(length):
            return "소켓 경로가 너무 깁니다 (\(length) 바이트, 최대 103 바이트)."
        case let .alreadyRunning(path):
            return "이미 다른 enclave-ssh-queue 인스턴스가 소켓에서 실행 중입니다: \(path)"
        case let .pathIsNotSocket(path):
            return "소켓 경로에 일반 파일 또는 심볼릭 링크가 이미 존재합니다: \(path)"
        case let .syscallFailed(name, code):
            return "소켓 시스템 호출 \(name) 실패 (errno=\(code): \(String(cString: strerror(code))))"
        }
    }
}

internal final class WakePipeSignal: Sendable {
    private let writeFDBox: LockedValueBox<Int32>

    internal init(writeFD: Int32) {
        self.writeFDBox = LockedValueBox(writeFD)
    }

    internal func wake() {
        let fd = writeFDBox.get()
        guard fd >= 0 else { return }
        var signalByte: UInt8 = 1
        _ = write(fd, &signalByte, 1)
    }

    internal func closeWriter() {
        let previousFD = writeFDBox.withLock { fd -> Int32 in
            let current = fd
            fd = -1
            return current
        }
        if previousFD >= 0 {
            close(previousFD)
        }
    }
}

internal enum UnixDomainSocketSupport {
    internal static func bindAndListen(socketURL: URL, maxConcurrentConnections: Int) throws -> Int32 {
        _ = signal(SIGPIPE, SIG_IGN)
        try SecureEnclaveKeyStore.ensurePrivateDirectory(socketURL.deletingLastPathComponent())
        let path = socketURL.path
        let pathBytes = Array(path.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard pathBytes.count <= maxSunPath else {
            throw SocketServerError.socketPathTooLong(pathBytes.count)
        }

        try cleanStaleSocketIfSafe(at: path)

        let listenFD = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFD >= 0 else {
            throw SocketServerError.syscallFailed("socket", errno)
        }
        disableSigPipe(fd: listenFD)

        var address = makeSockAddrUn(pathBytes: pathBytes)
        let bindResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPointer in
                bind(listenFD, sockPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let errorCode = errno
            close(listenFD)
            throw SocketServerError.syscallFailed("bind", errorCode)
        }

        guard chmod(path, 0o600) == 0 else {
            let errorCode = errno
            close(listenFD)
            unlink(path)
            throw SocketServerError.syscallFailed("chmod", errorCode)
        }

        guard listen(listenFD, Int32(min(maxConcurrentConnections, 128))) == 0 else {
            let errorCode = errno
            close(listenFD)
            unlink(path)
            throw SocketServerError.syscallFailed("listen", errorCode)
        }
        return listenFD
    }

    internal static func disableSigPipe(fd: Int32) {
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
    }

    internal static func connectUnixSocket(path: String) -> Int32? {
        let pathBytes = Array(path.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard pathBytes.count <= maxSunPath else { return nil }

        let clientFD = socket(AF_UNIX, SOCK_STREAM, 0)
        guard clientFD >= 0 else { return nil }
        disableSigPipe(fd: clientFD)

        var address = makeSockAddrUn(pathBytes: pathBytes)
        let connectResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPointer in
                connect(clientFD, sockPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            close(clientFD)
            return nil
        }
        return clientFD
    }

    internal static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return true }
            return writeAllPointerBytes(fd: fd, baseAddress: baseAddress, count: rawBuffer.count)
        }
    }

    private static func writeAllPointerBytes(
        fd: Int32,
        baseAddress: UnsafeRawPointer,
        count: Int
    ) -> Bool {
        var remainingBytes = count
        var offset = 0
        while remainingBytes > 0 {
            let written = write(fd, baseAddress.advanced(by: offset), remainingBytes)
            if written < 0 {
                if errno == EINTR { continue }
                return false
            }
            if written == 0 { return false }
            offset += written
            remainingBytes -= written
        }
        return true
    }

    internal static func isPeerDisconnected(clientFD: Int32, revents: Int16) -> Bool {
        if (revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
            return true
        }
        if (revents & Int16(POLLIN)) != 0 {
            var peekByte: UInt8 = 0
            let peekResult = recv(clientFD, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
            return peekResult == 0
        }
        return false
    }

    internal static func drainWakePipe(readFD: Int32) {
        var drainBuffer = [UInt8](repeating: 0, count: 16)
        _ = read(readFD, &drainBuffer, drainBuffer.count)
    }

    internal static func cleanStaleSocketIfSafe(at path: String) throws {
        var entryStat = stat()
        guard lstat(path, &entryStat) == 0 else { return }
        guard (entryStat.st_mode & S_IFMT) == S_IFSOCK else {
            throw SocketServerError.pathIsNotSocket(path)
        }

        if let probeFD = connectUnixSocket(path: path) {
            close(probeFD)
            throw SocketServerError.alreadyRunning(path)
        }
        guard unlink(path) == 0 else {
            throw SocketServerError.syscallFailed("unlink", errno)
        }
    }

    internal static func makeSockAddrUn(pathBytes: [UInt8]) -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: UInt8.self, capacity: pathBytes.count + 1) { destination in
                for (index, byte) in pathBytes.enumerated() {
                    destination[index] = byte
                }
                destination[pathBytes.count] = 0
            }
        }
        return address
    }
}
