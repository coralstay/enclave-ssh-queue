// ---
// title: PreConnectGateServer
// description: Git 원격 접속 전 승인 대기 게이트 서버(gate.sock) 및 core.sshCommand 클라이언트(ssh-gate)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-17'
// ---
// [왜] git push가 GitHub TCP 연결을 먼저 연 채 대기하면 서버 LoginGraceTime(약 120초)으로 연결이 끊어진다.
//   연결 전 게이트(core.sshCommand = enclave-ssh-queue ssh-gate)에서 먼저 승인 대기하고, 승인 직후 같은 PID로
//   /usr/bin/ssh를 execv하면 유휴 만료를 구조적으로 0건으로 없애고 단일 승인 티켓으로 1회 클릭 푸시를 완결할 수 있다.
// [동작] AF_UNIX(0600, getpeereid 검증) gate.sock에서 self-pipe poll(-1)로 무제한(CPU 0%) 대기하며,
//   승인 시 단일 사용 PID 바인딩 티켓을 발급하고 클라이언트는 즉시 /usr/bin/ssh로 프로세스를 교체한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 게이트 승인 -> 단일 티켓 서명 -> 2회차 재사용 차단 -> 잠금 시 티켓 회수 및 실제 유닉스 소켓 왕복을 검증한다.
// [한계] core.sshCommand를 경유하는 Git 명령(push/fetch/pull/ls-remote)에 적용되며, 사용자가 직접 호출하는 일반 ssh 명령은 기존 agent.sock 경로를 따른다.

import Darwin
import Foundation

public enum GateDecision: String, Codable, Equatable, Sendable {
    case approved
    case rejected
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

public final class PreConnectGateServer: @unchecked Sendable {
    public static let defaultMaxConcurrentConnections = 64
    private static let maxRequestLineBytes = 16 * 1024

    public static func defaultSocketURL(baseDirectory: URL = SecureEnclaveKeyStore.defaultBaseDirectory()) -> URL {
        baseDirectory.appendingPathComponent("gate.sock")
    }

    public static func siblingGateSocketURL(forAgentSocketURL agentURL: URL) -> URL {
        agentURL.deletingLastPathComponent().appendingPathComponent("gate.sock")
    }

    public let socketURL: URL
    private let coordinator: ApprovalQueueCoordinator
    private let maxConcurrentConnections: Int
    private let acceptQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.gate-accept")
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var isRunning = false
    private var activeClientFDs: Set<Int32> = []
    private var activeWakeSignals: [ObjectIdentifier: WakePipeSignal] = [:]

    public init(
        socketURL: URL = PreConnectGateServer.defaultSocketURL(),
        coordinator: ApprovalQueueCoordinator,
        maxConcurrentConnections: Int = PreConnectGateServer.defaultMaxConcurrentConnections
    ) {
        self.socketURL = socketURL
        self.coordinator = coordinator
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
        let wakes = Array(activeWakeSignals.values)
        lock.unlock()

        if serverFD >= 0 {
            shutdown(serverFD, SHUT_RDWR)
            close(serverFD)
        }
        for clientFD in clients {
            shutdown(clientFD, SHUT_RDWR)
        }
        for wake in wakes {
            wake.wake()
        }
        unlink(socketURL.path)
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            var clientAddr = sockaddr_un()
            var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    accept(listenFD, sockPtr, &addrLen)
                }
            }
            if clientFD < 0 {
                let err = errno
                if err == EINTR { continue }
                lock.lock()
                let running = isRunning
                lock.unlock()
                if !running { break }
                if err == EBADF || err == EINVAL { break }
                usleep(10_000)
                continue
            }

            var noSigPipe: Int32 = 1
            _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            guard verifySameUser(clientFD: clientFD) else {
                close(clientFD)
                continue
            }

            lock.lock()
            let underLimit = activeClientFDs.count < maxConcurrentConnections
            if underLimit {
                activeClientFDs.insert(clientFD)
            }
            lock.unlock()

            guard underLimit else {
                close(clientFD)
                continue
            }

            let worker = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.gate-client-\(clientFD)")
            worker.async { [weak self] in
                self?.handleClient(clientFD: clientFD)
            }
        }
    }

    private func verifySameUser(clientFD: Int32) -> Bool {
        var euid: uid_t = 0
        var egid: gid_t = 0
        guard getpeereid(clientFD, &euid, &egid) == 0 else {
            return false
        }
        return euid == geteuid()
    }

    private func handleClient(clientFD: Int32) {
        defer {
            lock.lock()
            activeClientFDs.remove(clientFD)
            lock.unlock()
            close(clientFD)
        }

        let peer = PeerProcessInspector.inspect(socketFD: clientFD)
        guard let lineData = readLineWithTimeout(fd: clientFD, timeoutMS: 2_000),
              let req = try? JSONDecoder().decode(GateClientRequest.self, from: lineData)
        else {
            _ = writeReply(fd: clientFD, reply: GateServerReply(decision: .error, message: "잘못된 게이트 요청입니다."))
            return
        }

        guard let reply = awaitGateDecisionOrDisconnect(clientFD: clientFD, request: req, peer: peer) else {
            return
        }
        _ = writeReply(fd: clientFD, reply: reply)
    }

    private func awaitGateDecisionOrDisconnect(
        clientFD: Int32,
        request: GateClientRequest,
        peer: PeerProcessInfo
    ) -> GateServerReply? {
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else {
            return GateServerReply(decision: .error, message: "self-pipe 생성 실패")
        }
        let wakeReadFD = pipeFDs[0]
        let wakeWriteFD = pipeFDs[1]
        let wakeSignal = WakePipeSignal(writeFD: wakeWriteFD)
        let wakeID = ObjectIdentifier(wakeSignal)

        lock.lock()
        activeWakeSignals[wakeID] = wakeSignal
        lock.unlock()

        defer {
            lock.lock()
            activeWakeSignals.removeValue(forKey: wakeID)
            lock.unlock()
            wakeSignal.closeWriter()
            close(wakeReadFD)
        }

        let requestID = UUID()
        let box = GateReplyBox()
        let coord = coordinator

        let gateTask = Task {
            let reply = await coord.enqueuePreConnectGate(
                requestID: requestID,
                hostSummary: request.hostSummary,
                remoteCommand: request.remoteCommand,
                peer: peer
            )
            box.set(reply)
            wakeSignal.wake()
        }

        while true {
            if let ready = box.get() {
                return ready
            }

            var pfds: [pollfd] = [
                pollfd(fd: clientFD, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0),
                pollfd(fd: wakeReadFD, events: Int16(POLLIN), revents: 0),
            ]
            let rc = poll(&pfds, nfds_t(pfds.count), -1)
            if rc < 0 {
                if errno == EINTR { continue }
                gateTask.cancel()
                return nil
            }

            if (pfds[1].revents & Int16(POLLIN | POLLHUP)) != 0 {
                var drain = [UInt8](repeating: 0, count: 16)
                _ = read(wakeReadFD, &drain, drain.count)
                if let ready = box.get() {
                    return ready
                }
            }

            let clientEvents = pfds[0].revents
            if (clientEvents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                gateTask.cancel()
                return nil
            }
            if (clientEvents & Int16(POLLIN)) != 0 {
                var peekByte: UInt8 = 0
                let peekRC = recv(clientFD, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
                if peekRC == 0 {
                    gateTask.cancel()
                    return nil
                }
            }
        }
    }

    private func readLineWithTimeout(fd: Int32, timeoutMS: Int32) -> Data? {
        var buffer = Data()
        var byte: UInt8 = 0
        while buffer.count < Self.maxRequestLineBytes {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let rc = poll(&pfd, 1, timeoutMS)
            if rc <= 0 { return nil }
            let n = read(fd, &byte, 1)
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { break }
            if byte == 0x0A { break }
            buffer.append(byte)
        }
        return buffer.isEmpty ? nil : buffer
    }

    private func writeReply(fd: Int32, reply: GateServerReply) -> Bool {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard var data = try? encoder.encode(reply) else { return false }
        data.append(0x0A)
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return true }
            var remaining = raw.count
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
        guard lstat(path, &st) == 0 else { return }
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

public enum PreConnectGateClient {
    private static let optionsWithArgument: Set<String> = [
        "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
        "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q",
        "-R", "-S", "-W", "-w",
    ]

    /// Returns true when ssh is being invoked for non-network version/config/control probes (e.g. `ssh -V`, `ssh -G`, `ssh -O`).
    public static func shouldBypassGate(sshArgs: [String], environment: [String: String] = ProcessInfo.processInfo.environment) -> Bool {
        if environment["ENCLAVE_SSH_QUEUE_BYPASS_GATE"] == "1" {
            return true
        }
        guard !sshArgs.isEmpty else { return true }
        var i = 0
        while i < sshArgs.count {
            let arg = sshArgs[i]
            if arg == "--" { break }
            if arg == "-V" || arg == "-G" || arg == "-O" {
                return true
            }
            if optionsWithArgument.contains(arg) {
                i += 2
                continue
            }
            if !arg.hasPrefix("-") {
                break
            }
            i += 1
        }
        return false
    }

    /// Parses destination host and remote command from OpenSSH arguments passed by `git`.
    public static func extractHostAndCommand(from sshArgs: [String]) -> (host: String, remoteCommand: String) {
        var positionals: [String] = []
        var i = 0
        var endOfOptions = false
        while i < sshArgs.count {
            let arg = sshArgs[i]
            if !endOfOptions {
                if arg == "--" {
                    endOfOptions = true
                    i += 1
                    continue
                }
                if optionsWithArgument.contains(arg) {
                    i += 2
                    continue
                }
                if arg.hasPrefix("-") {
                    i += 1
                    continue
                }
            }
            positionals.append(arg)
            i += 1
        }
        let host = positionals.first ?? ""
        let remoteCmd = positionals.dropFirst().joined(separator: " ")
        return (host, remoteCmd)
    }

    /// Connects to `gate.sock` and waits until the user approves, rejects, or cancels.
    /// Returns `nil` when `gate.sock` is unavailable (e.g., daemon stopped), allowing graceful fallback to `/usr/bin/ssh`.
    public static func requestApproval(socketPath: String, sshArgs: [String]) -> GateServerReply? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        let pathBytes = Array(socketPath.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard pathBytes.count <= maxSunPath else { return nil }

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

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRC == 0 else {
            return nil
        }

        let (host, remoteCmd) = extractHostAndCommand(from: sshArgs)
        let payload = GateClientRequest(sshArgs: sshArgs, hostSummary: host, remoteCommand: remoteCmd)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard var reqData = try? encoder.encode(payload) else { return nil }
        reqData.append(0x0A)

        let written = reqData.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var remaining = raw.count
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
        guard written else { return nil }

        // Block indefinitely until the user approves or rejects (0% CPU, zero GitHub LoginGraceTime).
        var responseData = Data()
        var byte: UInt8 = 0
        while responseData.count < 16 * 1024 {
            let n = read(fd, &byte, 1)
            if n < 0 {
                if errno == EINTR { continue }
                return GateServerReply(decision: .error, message: "게이트 소켓 읽기 오류")
            }
            if n == 0 {
                return GateServerReply(decision: .error, message: "게이트 데몬 연결이 종료되었습니다.")
            }
            if byte == 0x0A { break }
            responseData.append(byte)
        }
        guard !responseData.isEmpty,
              let reply = try? JSONDecoder().decode(GateServerReply.self, from: responseData)
        else {
            return GateServerReply(decision: .error, message: "게이트 응답 해석 실패")
        }
        return reply
    }

    /// Replaces the current process in-place with `/usr/bin/ssh`, preserving the exact PID (`boundPID`)
    /// so the single-use `GateApprovalGrant` matches `LOCAL_PEERPID` cleanly without a second prompt.
    public static func execSSH(sshArgs: [String], sshBinary: String = "/usr/bin/ssh") -> Never {
        let fullArgs = [sshBinary] + sshArgs
        var cStrings = fullArgs.map { strdup($0) }
        cStrings.append(nil)
        execv(sshBinary, &cStrings)
        let err = errno
        fputs("enclave-ssh-queue: \(sshBinary) 실행 실패 (errno=\(err): \(String(cString: strerror(err))))\n", stderr)
        _exit(127)
    }

    /// Probes whether `gate.sock` is currently accepting connections.
    public static func isGateListening(socketPath: String) -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        let pathBytes = Array(socketPath.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
        guard pathBytes.count <= maxSunPath else { return false }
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
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        return rc == 0
    }
}

private final class GateReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var reply: GateServerReply?

    func set(_ value: GateServerReply) {
        lock.lock()
        reply = value
        lock.unlock()
    }

    func get() -> GateServerReply? {
        lock.lock()
        defer { lock.unlock() }
        return reply
    }
}
