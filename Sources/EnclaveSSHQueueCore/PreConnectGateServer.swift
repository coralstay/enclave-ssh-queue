// ---
// title: PreConnectGateServer
// description: Git 원격 접속 전 승인 대기 게이트 서버(gate.sock)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] git push가 GitHub TCP 연결을 먼저 연 채 대기하면 서버 LoginGraceTime(약 120초)으로 연결이 끊어진다.
//   연결 전 게이트(gate.sock)에서 먼저 승인 대기해 유휴 만료를 구조적으로 0건으로 없앤다.
// [동작] AF_UNIX(0600, getpeereid 검증) gate.sock에서 self-pipe poll(-1)로 무제한(CPU 0%) 대기하며,
//   승인 시 단일 사용 PID 바인딩 티켓을 발급하고 LockedValueBox로 서버 상태를 표준 Sendable로 보호한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 게이트 승인·단일 티켓·잠금 회수·유닉스 소켓 왕복을 검증한다.
// [한계] core.sshCommand를 경유하는 Git 명령(push/fetch/pull/ls-remote)에 적용된다.

import Darwin
import Foundation

public final class PreConnectGateServer: Sendable {
    public static let defaultMaxConcurrentConnections = 64
    private static let maxRequestLineBytes = 16 * 1024

    private struct ServerState: Sendable {
        var listenFD: Int32 = -1
        var isRunning: Bool = false
        var activeClientFDs: Set<Int32> = []
        var activeWakeSignals: [ObjectIdentifier: WakePipeSignal] = [:]
    }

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
    private let stateBox = LockedValueBox(ServerState())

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
        let alreadyRunning = stateBox.withLock { $0.isRunning }
        if alreadyRunning { return }

        let listenFD = try UnixDomainSocketSupport.bindAndListen(
            socketURL: socketURL,
            maxConcurrentConnections: maxConcurrentConnections
        )
        stateBox.withLock { state in
            state.listenFD = listenFD
            state.isRunning = true
        }
        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: listenFD)
        }
    }

    public func stop() {
        let shutdownSnapshot = stateBox.withLock { state -> (Int32, Set<Int32>, [WakePipeSignal])? in
            guard state.isRunning else { return nil }
            state.isRunning = false
            let serverFD = state.listenFD
            state.listenFD = -1
            return (serverFD, state.activeClientFDs, Array(state.activeWakeSignals.values))
        }
        guard let (serverFD, clients, wakeSignals) = shutdownSnapshot else { return }

        if serverFD >= 0 {
            shutdown(serverFD, SHUT_RDWR)
            close(serverFD)
        }
        for clientFD in clients {
            shutdown(clientFD, SHUT_RDWR)
        }
        for wakeSignal in wakeSignals {
            wakeSignal.wake()
        }
        unlink(socketURL.path)
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            let clientFD = acceptNextClient(listenFD: listenFD)
            if clientFD < 0 {
                let errorCode = errno
                if errorCode == EINTR { continue }
                let stillRunning = stateBox.withLock { $0.isRunning }
                if !stillRunning || errorCode == EBADF || errorCode == EINVAL { break }
                usleep(10_000)
                continue
            }

            UnixDomainSocketSupport.disableSigPipe(fd: clientFD)
            guard verifySameUser(clientFD: clientFD), registerClientIfUnderLimit(clientFD: clientFD) else {
                close(clientFD)
                continue
            }

            let worker = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.gate-client-\(clientFD)")
            worker.async { [weak self] in
                self?.handleClient(clientFD: clientFD)
            }
        }
    }

    private func acceptNextClient(listenFD: Int32) -> Int32 {
        var clientAddr = sockaddr_un()
        var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        return withUnsafeMutablePointer(to: &clientAddr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPointer in
                accept(listenFD, sockPointer, &addrLen)
            }
        }
    }

    private func registerClientIfUnderLimit(clientFD: Int32) -> Bool {
        let limit = maxConcurrentConnections
        return stateBox.withLock { state in
            guard state.activeClientFDs.count < limit else { return false }
            state.activeClientFDs.insert(clientFD)
            return true
        }
    }

    private func verifySameUser(clientFD: Int32) -> Bool {
        var effectiveUID: uid_t = 0
        var effectiveGID: gid_t = 0
        guard getpeereid(clientFD, &effectiveUID, &effectiveGID) == 0 else {
            return false
        }
        return effectiveUID == geteuid()
    }

    private func handleClient(clientFD: Int32) {
        defer {
            stateBox.withLock { state in
                _ = state.activeClientFDs.remove(clientFD)
            }
            close(clientFD)
        }

        let peer = PeerProcessInspector.inspect(socketFD: clientFD)
        guard let lineData = readLineWithTimeout(fd: clientFD, timeoutMS: 2_000),
              let request = try? JSONDecoder().decode(GateClientRequest.self, from: lineData)
        else {
            _ = writeReply(fd: clientFD, reply: GateServerReply(decision: .error, message: "잘못된 게이트 요청입니다."))
            return
        }

        guard let reply = awaitGateDecisionOrDisconnect(clientFD: clientFD, request: request, peer: peer) else {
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
        let wakeSignal = WakePipeSignal(writeFD: pipeFDs[1])
        let wakeID = ObjectIdentifier(wakeSignal)

        stateBox.withLock { $0.activeWakeSignals[wakeID] = wakeSignal }
        defer {
            stateBox.withLock { _ = $0.activeWakeSignals.removeValue(forKey: wakeID) }
            wakeSignal.closeWriter()
            close(wakeReadFD)
        }

        let requestID = UUID()
        let replyBox = LockedValueBox<GateServerReply?>(nil)
        let coord = coordinator

        let gateTask = Task {
            let reply = await coord.enqueuePreConnectGate(
                requestID: requestID,
                hostSummary: request.hostSummary,
                remoteCommand: request.remoteCommand,
                peer: peer
            )
            replyBox.set(reply)
            wakeSignal.wake()
        }

        return pollUntilGateReply(
            clientFD: clientFD,
            wakeReadFD: wakeReadFD,
            replyBox: replyBox,
            gateTask: gateTask
        )
    }

    private func pollUntilGateReply(
        clientFD: Int32,
        wakeReadFD: Int32,
        replyBox: LockedValueBox<GateServerReply?>,
        gateTask: Task<Void, Never>
    ) -> GateServerReply? {
        while true {
            if let readyReply = replyBox.get() {
                return readyReply
            }

            var pollFDs: [pollfd] = [
                pollfd(fd: clientFD, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0),
                pollfd(fd: wakeReadFD, events: Int16(POLLIN), revents: 0),
            ]
            let pollResult = poll(&pollFDs, nfds_t(pollFDs.count), -1)
            if pollResult < 0 {
                if errno == EINTR { continue }
                gateTask.cancel()
                return nil
            }

            if (pollFDs[1].revents & Int16(POLLIN | POLLHUP)) != 0 {
                UnixDomainSocketSupport.drainWakePipe(readFD: wakeReadFD)
                if let readyReply = replyBox.get() {
                    return readyReply
                }
            }
            if UnixDomainSocketSupport.isPeerDisconnected(clientFD: clientFD, revents: pollFDs[0].revents) {
                gateTask.cancel()
                return nil
            }
        }
    }

    private func readLineWithTimeout(fd: Int32, timeoutMS: Int32) -> Data? {
        var buffer = Data()
        var byte: UInt8 = 0
        while buffer.count < Self.maxRequestLineBytes {
            var pollDescriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&pollDescriptor, 1, timeoutMS) <= 0 { return nil }
            let bytesRead = read(fd, &byte, 1)
            if bytesRead < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if bytesRead == 0 || byte == 0x0A { break }
            buffer.append(byte)
        }
        return buffer.isEmpty ? nil : buffer
    }

    private func writeReply(fd: Int32, reply: GateServerReply) -> Bool {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard var data = try? encoder.encode(reply) else { return false }
        data.append(0x0A)
        return UnixDomainSocketSupport.writeAll(fd: fd, data: data)
    }
}
