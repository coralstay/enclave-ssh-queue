// ---
// title: SSHAgentSocketServer
// description: POSIX 유닉스 도메인 소켓 기반 OpenSSH 에이전트 서버 (완전 프레임 조립·동시 연결·클라이언트 이탈 감지)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 외부 패키지 없이 macOS POSIX 유닉스 도메인 소켓(0600)에서 여러 SSH 클라이언트를 동시에 수락하고,
//   4바이트 분할 읽기 안전성(short read 차단)과 클라이언트 종료 즉시 대기열 자동 회수를 보장해야 한다.
// [동작] start()로 소켓을 바인드하고 연결마다 전용 스레드/태스크로 프레임을 읽어 ApprovalQueueCoordinator에 전달하며,
//   대기 중 poll()+MSG_PEEK로 피어 종료(EOF)를 감시해 고아 요청을 즉시 취소한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 실제 ssh-add -L, ssh-keygen -Y sign/verify, 분할 전송, 조기 종료 회수로 검증한다.
// [한계] 유닉스 도메인 소켓 경로 길이는 macOS sockaddr_un.sun_path 제한(103바이트) 이내여야 한다.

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

public final class SSHAgentSocketServer: @unchecked Sendable {
    public static func defaultSocketURL() -> URL {
        SecureEnclaveKeyStore.defaultBaseDirectory().appendingPathComponent("agent.sock")
    }

    public let socketURL: URL
    private let coordinator: ApprovalQueueCoordinator
    private let acceptQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.accept")
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false
    private var activeClientFDs: Set<Int32> = []

    public init(socketURL: URL = SSHAgentSocketServer.defaultSocketURL(), coordinator: ApprovalQueueCoordinator) {
        self.socketURL = socketURL
        self.coordinator = coordinator
    }

    public func start() throws {
        lock.lock()
        if isRunning {
            lock.unlock()
            return
        }
        lock.unlock()

        try SecureEnclaveKeyStore.ensurePrivateDirectory(socketURL.deletingLastPathComponent())
        let path = socketURL.path
        let pathBytes = Array(path.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard pathBytes.count <= maxSunPath else {
            throw SocketServerError.socketPathTooLong(pathBytes.count)
        }

        try cleanStaleSocketIfSafe(at: path)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketServerError.syscallFailed("socket", errno)
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = makeSockAddrUn(pathBytes: pathBytes)
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRC == 0 else {
            let err = errno
            close(fd)
            throw SocketServerError.syscallFailed("bind", err)
        }

        guard chmod(path, 0o600) == 0 else {
            let err = errno
            close(fd)
            unlink(path)
            throw SocketServerError.syscallFailed("chmod", err)
        }

        guard listen(fd, 64) == 0 else {
            let err = errno
            close(fd)
            unlink(path)
            throw SocketServerError.syscallFailed("listen", err)
        }

        lock.lock()
        listenFD = fd
        isRunning = true
        lock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
    }

    public func stop() {
        lock.lock()
        guard isRunning else {
            lock.unlock()
            return
        }
        isRunning = false
        let serverFD = listenFD
        listenFD = -1
        let clients = activeClientFDs
        activeClientFDs.removeAll()
        lock.unlock()

        if serverFD >= 0 {
            shutdown(serverFD, SHUT_RDWR)
            close(serverFD)
        }
        for clientFD in clients {
            shutdown(clientFD, SHUT_RDWR)
        }
        unlink(socketURL.path)
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            var clientAddr = sockaddr_storage()
            var clientLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    accept(listenFD, sockPtr, &clientLen)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }

            var noSigPipe: Int32 = 1
            _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            lock.lock()
            let stillRunning = isRunning
            if stillRunning {
                activeClientFDs.insert(clientFD)
            }
            lock.unlock()

            if !stillRunning {
                close(clientFD)
                break
            }

            let peer = PeerProcessInspector.inspect(socketFD: clientFD)
            let clientThread = Thread { [weak self] in
                self?.handleClientOnDedicatedThread(fd: clientFD, peer: peer)
            }
            clientThread.name = "enclave-ssh-queue.client.\(clientFD)"
            clientThread.start()
        }
    }

    private func handleClientOnDedicatedThread(fd: Int32, peer: PeerProcessInfo) {
        defer {
            lock.lock()
            activeClientFDs.remove(fd)
            lock.unlock()
            close(fd)
        }

        var frameBuffer = SSHAgentFrameBuffer()
        var readChunk = [UInt8](repeating: 0, count: 4096)

        while true {
            do {
                while let frame = try frameBuffer.nextFrame() {
                    guard let response = processFrameBlocking(frame, clientFD: fd, peer: peer) else {
                        return
                    }
                    let encodedPayload = try SSHAgentCodec.encodeResponse(response)
                    let encodedFrame = try SSHAgentFrameBuffer.encodeFrame(encodedPayload)
                    guard writeAll(fd: fd, data: encodedFrame) else {
                        return
                    }
                }
            } catch {
                // Malformed frame or protocol violation: fail closed and close socket.
                if let failPayload = try? SSHAgentCodec.encodeResponse(.failure),
                   let failFrame = try? SSHAgentFrameBuffer.encodeFrame(failPayload)
                {
                    _ = writeAll(fd: fd, data: failFrame)
                }
                return
            }

            let bytesRead = readBlockingChunk(fd: fd, buffer: &readChunk)
            if bytesRead <= 0 {
                return
            }
            do {
                try frameBuffer.append(Data(readChunk.prefix(bytesRead)))
            } catch {
                return
            }
        }
    }

    private func processFrameBlocking(
        _ frame: Data,
        clientFD: Int32,
        peer: PeerProcessInfo
    ) -> SSHAgentResponse? {
        let request: SSHAgentRequest
        do {
            request = try SSHAgentCodec.decodeRequest(frame)
        } catch {
            return .failure
        }

        switch request {
        case .requestIdentities:
            let box = ResponseBox()
            let sem = DispatchSemaphore(value: 0)
            let coord = coordinator
            Task.detached(priority: .userInitiated) {
                let identities = await coord.listIdentities()
                box.set(.identities(identities))
                sem.signal()
            }
            sem.wait()
            return box.get() ?? .failure

        case let .signRequest(keyBlob, data, _):
            return awaitSignRequestWithPeerPoll(
                clientFD: clientFD,
                keyBlob: keyBlob,
                payload: data,
                peer: peer
            )

        case .unsupported:
            return .failure
        }
    }

    /// Waits for user approval while polling clientFD on this dedicated thread so peer disconnects cancel immediately.
    private func awaitSignRequestWithPeerPoll(
        clientFD: Int32,
        keyBlob: Data,
        payload: Data,
        peer: PeerProcessInfo
    ) -> SSHAgentResponse? {
        let requestID = UUID()
        let box = ResponseBox()
        let coord = coordinator

        let signTask = Task.detached(priority: .userInitiated) {
            let response = await coord.enqueueSignRequest(
                requestID: requestID,
                keyBlob: keyBlob,
                payload: payload,
                peer: peer
            )
            box.set(response)
        }

        while true {
            if let ready = box.get() {
                return ready
            }
            lock.lock()
            let serverAlive = isRunning
            lock.unlock()
            if !serverAlive {
                signTask.cancel()
                Task.detached { await coord.cancelDisconnectedRequest(id: requestID) }
                return nil
            }

            var pfd = pollfd(fd: clientFD, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0)
            let rc = poll(&pfd, 1, 50)
            if rc > 0 {
                if (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    signTask.cancel()
                    Task.detached { await coord.cancelDisconnectedRequest(id: requestID) }
                    return nil
                }
                if (pfd.revents & Int16(POLLIN)) != 0 {
                    var peekByte: UInt8 = 0
                    let peekRC = recv(clientFD, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
                    if peekRC == 0 {
                        signTask.cancel()
                        Task.detached { await coord.cancelDisconnectedRequest(id: requestID) }
                        return nil
                    }
                }
            } else if rc < 0 && errno != EINTR {
                signTask.cancel()
                Task.detached { await coord.cancelDisconnectedRequest(id: requestID) }
                return nil
            }
        }
    }

    private func readBlockingChunk(fd: Int32, buffer: inout [UInt8]) -> Int {
        while true {
            let n = read(fd, &buffer, buffer.count)
            if n < 0 {
                if errno == EINTR { continue }
                return -1
            }
            return n
        }
    }

    private func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return true }
            var remaining = rawBuffer.count
            var offset = 0
            while remaining > 0 {
                let n = write(fd, base.advanced(by: offset), remaining)
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if n == 0 { return false }
                offset += n
                remaining -= n
            }
            return true
        }
    }

    private func cleanStaleSocketIfSafe(at path: String) throws {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            return
        }
        guard (st.st_mode & S_IFMT) == S_IFSOCK else {
            throw SocketServerError.pathIsNotSocket(path)
        }

        // Probe whether another live agent is already listening on this socket.
        let probeFD = socket(AF_UNIX, SOCK_STREAM, 0)
        if probeFD >= 0 {
            defer { close(probeFD) }
            var addr = makeSockAddrUn(pathBytes: Array(path.utf8))
            let connectRC = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    connect(probeFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            if connectRC == 0 {
                throw SocketServerError.alreadyRunning(path)
            }
        }

        guard unlink(path) == 0 else {
            throw SocketServerError.syscallFailed("unlink", errno)
        }
    }

    private func makeSockAddrUn(pathBytes: [UInt8]) -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: UInt8.self, capacity: pathBytes.count + 1) { dst in
                for (index, byte) in pathBytes.enumerated() {
                    dst[index] = byte
                }
                dst[pathBytes.count] = 0
            }
        }
        return addr
    }
}

private final class ResponseBox: @unchecked Sendable {
    private let lock = NSLock()
    private var response: SSHAgentResponse?

    func set(_ value: SSHAgentResponse) {
        lock.lock()
        response = value
        lock.unlock()
    }

    func get() -> SSHAgentResponse? {
        lock.lock()
        defer { lock.unlock() }
        return response
    }
}
