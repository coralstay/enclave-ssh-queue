// ---
// title: SSHAgentSocketServer
// description: POSIX 유닉스 도메인 소켓 OpenSSH 에이전트 서버 (self-pipe 이벤트 대기·동시 연결 상한·단일 취소 경로)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-17'
// ---
// [왜] 바쁜 50ms 폴링 루프·무제한 스레드 생성·협동 스레드 풀 세마포어 블로킹·이중 취소 호출을 없애고,
//   4바이트 분할 읽기 안전성과 0ms 승인 깨우기·피어 이탈 즉시 회수를 이벤트 기반으로 보장해야 한다.
// [동작] 연결당 self-pipe와 clientFD를 poll(-1)로 동시 감시해 승인 응답 시 즉시 깨우고, 연결 상한(64)을 강제하며,
//   공개키 조회(requestIdentities)는 스레드 안전한 동기 제공자로 직접 응답한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 실제 ssh-add -L, 다중 ssh-keygen -Y sign/verify, 분할 전송, 이탈 회수로 검증한다.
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
    public static let defaultMaxConcurrentConnections = 64

    public static func defaultSocketURL() -> URL {
        SecureEnclaveKeyStore.defaultBaseDirectory().appendingPathComponent("agent.sock")
    }

    public let socketURL: URL
    private let coordinator: ApprovalQueueCoordinator
    private let identitiesProvider: (@Sendable () -> [SSHPublicIdentity])?
    private let maxConcurrentConnections: Int
    private let acceptQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.accept")
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false
    private var activeClientFDs: Set<Int32> = []
    private var activeWakeSignals: [ObjectIdentifier: WakePipeSignal] = [:]

    public init(
        socketURL: URL = SSHAgentSocketServer.defaultSocketURL(),
        coordinator: ApprovalQueueCoordinator,
        identitiesProvider: (@Sendable () -> [SSHPublicIdentity])? = nil,
        maxConcurrentConnections: Int = SSHAgentSocketServer.defaultMaxConcurrentConnections
    ) {
        self.socketURL = socketURL
        self.coordinator = coordinator
        self.identitiesProvider = identitiesProvider
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
    }

    public func start() throws {
        lock.lock()
        if isRunning {
            lock.unlock()
            return
        }
        lock.unlock()

        _ = signal(SIGPIPE, SIG_IGN)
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

        guard listen(fd, Int32(min(maxConcurrentConnections, 128))) == 0 else {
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
        let signals = Array(activeWakeSignals.values)
        activeWakeSignals.removeAll()
        lock.unlock()

        if serverFD >= 0 {
            shutdown(serverFD, SHUT_RDWR)
            close(serverFD)
        }
        for sig in signals {
            sig.wake()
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
            let underLimit = activeClientFDs.count < maxConcurrentConnections
            if stillRunning && underLimit {
                activeClientFDs.insert(clientFD)
            }
            lock.unlock()

            if !stillRunning {
                close(clientFD)
                break
            }
            if !underLimit {
                // Fail-closed under connection flood: close excess connection cleanly without spawning a thread.
                close(clientFD)
                continue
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
            // Fast synchronous read without blocking an OS thread on Swift's cooperative pool.
            if let provider = identitiesProvider {
                return .identities(provider())
            }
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
            return awaitSignRequestEventDriven(
                clientFD: clientFD,
                keyBlob: keyBlob,
                payload: data,
                peer: peer
            )

        case .unsupported:
            return .failure
        }
    }

    /// Event-driven wait using a self-pipe + poll([clientFD, wakeReadFD], -1): 0% idle CPU, 0ms wakeup, instant EOF detect.
    private func awaitSignRequestEventDriven(
        clientFD: Int32,
        keyBlob: Data,
        payload: Data,
        peer: PeerProcessInfo
    ) -> SSHAgentResponse? {
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else {
            return .failure
        }
        let wakeReadFD = pipeFDs[0]
        let wakeWriteFD = pipeFDs[1]
        _ = fcntl(wakeReadFD, F_SETFL, O_NONBLOCK)
        _ = fcntl(wakeWriteFD, F_SETFL, O_NONBLOCK)
        _ = fcntl(wakeReadFD, F_SETFD, FD_CLOEXEC)
        _ = fcntl(wakeWriteFD, F_SETFD, FD_CLOEXEC)

        let wakeSignal = WakePipeSignal(writeFD: wakeWriteFD)
        let signalKey = ObjectIdentifier(wakeSignal)

        lock.lock()
        activeWakeSignals[signalKey] = wakeSignal
        lock.unlock()

        defer {
            lock.lock()
            activeWakeSignals.removeValue(forKey: signalKey)
            lock.unlock()
            wakeSignal.closeWriter()
            close(wakeReadFD)
        }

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
            wakeSignal.wake()
        }

        while true {
            if let ready = box.get() {
                return ready
            }
            lock.lock()
            let serverAlive = isRunning
            lock.unlock()
            if !serverAlive {
                // Single cancellation path: signTask.cancel() triggers onCancel cleanly once.
                signTask.cancel()
                return nil
            }

            var pfds = [
                pollfd(fd: clientFD, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0),
                pollfd(fd: wakeReadFD, events: Int16(POLLIN), revents: 0),
            ]
            let rc = poll(&pfds, 2, -1)
            if rc < 0 {
                if errno == EINTR { continue }
                signTask.cancel()
                return nil
            }

            // Drain wake pipe bytes if signalled.
            if (pfds[1].revents & Int16(POLLIN | POLLHUP)) != 0 {
                var drain = [UInt8](repeating: 0, count: 16)
                _ = read(wakeReadFD, &drain, drain.count)
                if let ready = box.get() {
                    return ready
                }
            }

            // Detect peer disconnect immediately.
            let clientEvents = pfds[0].revents
            if (clientEvents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                signTask.cancel()
                return nil
            }
            if (clientEvents & Int16(POLLIN)) != 0 {
                var peekByte: UInt8 = 0
                let peekRC = recv(clientFD, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
                if peekRC == 0 {
                    signTask.cancel()
                    return nil
                }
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

internal final class WakePipeSignal: @unchecked Sendable {
    private let lock = NSLock()
    private var writeFD: Int32

    init(writeFD: Int32) {
        self.writeFD = writeFD
    }

    func wake() {
        lock.lock()
        let fd = writeFD
        lock.unlock()
        guard fd >= 0 else { return }
        var byte: UInt8 = 1
        _ = write(fd, &byte, 1)
    }

    func closeWriter() {
        lock.lock()
        let fd = writeFD
        writeFD = -1
        lock.unlock()
        if fd >= 0 {
            close(fd)
        }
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
