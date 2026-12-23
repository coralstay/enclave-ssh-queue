// ---
// title: SSHAgentSocketServer
// description: POSIX 유닉스 도메인 소켓 OpenSSH 에이전트 서버 (self-pipe 이벤트 대기·동시 연결 상한·단일 취소 경로)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-23'
// ---
// [왜] 바쁜 50ms 폴링 루프·무제한 스레드 생성·협동 스레드 풀 세마포어 블로킹·이중 취소 호출을 없애고,
//   4바이트 분할 읽기 안전성과 0ms 승인 깨우기·피어 이탈 즉시 회수를 이벤트 기반으로 보장해야 한다.
// [동작] 연결당 self-pipe와 clientFD를 poll(-1)로 동시 감시해 승인 응답 시 즉시 깨우고, 연결 상한(64)을 강제하며,
//   LockedValueBox로 서버 상태를 표준 Sendable로 동기화한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 실제 ssh-add -L, 다중 ssh-keygen -Y sign/verify, 분할 전송, 이탈 회수로 검증한다.
// [한계] 유닉스 도메인 소켓 경로 길이는 macOS sockaddr_un.sun_path 제한(103바이트) 이내여야 한다.

import Darwin
import Foundation

public final class SSHAgentSocketServer: Sendable {
    public static let defaultMaxConcurrentConnections = 64

    private struct ServerState: Sendable {
        var listenFD: Int32 = -1
        var isRunning: Bool = false
        var activeClientFDs: Set<Int32> = []
        var activeWakeSignals: [ObjectIdentifier: WakePipeSignal] = [:]
    }

    public static func defaultSocketURL() -> URL {
        SecureEnclaveKeyStore.defaultBaseDirectory().appendingPathComponent("agent.sock")
    }

    public let socketURL: URL
    private let coordinator: ApprovalQueueCoordinator
    private let identitiesProvider: (@Sendable () -> [SSHPublicIdentity])?
    private let maxConcurrentConnections: Int
    private let acceptQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.accept")
    private let stateBox = LockedValueBox(ServerState())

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
            let clients = state.activeClientFDs
            state.activeClientFDs.removeAll()
            let signals = Array(state.activeWakeSignals.values)
            state.activeWakeSignals.removeAll()
            return (serverFD, clients, signals)
        }
        guard let (serverFD, clients, signals) = shutdownSnapshot else { return }

        if serverFD >= 0 {
            shutdown(serverFD, SHUT_RDWR)
            close(serverFD)
        }
        for signalItem in signals {
            signalItem.wake()
        }
        for clientFD in clients {
            shutdown(clientFD, SHUT_RDWR)
        }
        unlink(socketURL.path)
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            let clientFD = acceptNextClient(listenFD: listenFD)
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }
            UnixDomainSocketSupport.disableSigPipe(fd: clientFD)

            let admission = admitClientConnection(clientFD: clientFD)
            if !admission.stillRunning {
                close(clientFD)
                break
            }
            if !admission.accepted {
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

    private func acceptNextClient(listenFD: Int32) -> Int32 {
        var clientAddr = sockaddr_storage()
        var clientLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        return withUnsafeMutablePointer(to: &clientAddr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPointer in
                accept(listenFD, sockPointer, &clientLen)
            }
        }
    }

    private func admitClientConnection(clientFD: Int32) -> (stillRunning: Bool, accepted: Bool) {
        let limit = maxConcurrentConnections
        return stateBox.withLock { state in
            guard state.isRunning else { return (false, false) }
            guard state.activeClientFDs.count < limit else { return (true, false) }
            state.activeClientFDs.insert(clientFD)
            return (true, true)
        }
    }

    private func handleClientOnDedicatedThread(fd: Int32, peer: PeerProcessInfo) {
        defer {
            stateBox.withLock { state in
                _ = state.activeClientFDs.remove(fd)
            }
            close(fd)
        }

        var frameBuffer = SSHAgentFrameBuffer()
        var readChunk = [UInt8](repeating: 0, count: 4096)

        while true {
            guard drainBufferedFrames(&frameBuffer, clientFD: fd, peer: peer) else {
                return
            }
            let bytesRead = readBlockingChunk(fd: fd, buffer: &readChunk)
            if bytesRead <= 0 { return }
            do {
                try frameBuffer.append(Data(readChunk.prefix(bytesRead)))
            } catch {
                return
            }
        }
    }

    private func drainBufferedFrames(
        _ frameBuffer: inout SSHAgentFrameBuffer,
        clientFD: Int32,
        peer: PeerProcessInfo
    ) -> Bool {
        do {
            while let frame = try frameBuffer.nextFrame() {
                guard let response = processFrameBlocking(frame, clientFD: clientFD, peer: peer) else {
                    return false
                }
                let encodedPayload = try SSHAgentCodec.encodeResponse(response)
                let encodedFrame = try SSHAgentFrameBuffer.encodeFrame(encodedPayload)
                guard UnixDomainSocketSupport.writeAll(fd: clientFD, data: encodedFrame) else {
                    return false
                }
            }
            return true
        } catch {
            if let failPayload = try? SSHAgentCodec.encodeResponse(.failure),
               let failFrame = try? SSHAgentFrameBuffer.encodeFrame(failPayload)
            {
                _ = UnixDomainSocketSupport.writeAll(fd: clientFD, data: failFrame)
            }
            return false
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
            if let provider = identitiesProvider {
                return .identities(provider())
            }
            let responseBox = LockedValueBox<SSHAgentResponse?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            let coord = coordinator
            Task.detached(priority: .userInitiated) {
                let identities = await coord.listIdentities()
                responseBox.set(.identities(identities))
                semaphore.signal()
            }
            semaphore.wait()
            return responseBox.get() ?? .failure

        case let .signRequest(keyBlob, data, _):
            return awaitSignRequestEventDriven(clientFD: clientFD, keyBlob: keyBlob, payload: data, peer: peer)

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
        guard pipe(&pipeFDs) == 0 else { return .failure }
        let wakeReadFD = pipeFDs[0]
        let wakeWriteFD = pipeFDs[1]
        configureWakePipe(readFD: wakeReadFD, writeFD: wakeWriteFD)

        let wakeSignal = WakePipeSignal(writeFD: wakeWriteFD)
        let signalKey = ObjectIdentifier(wakeSignal)
        stateBox.withLock { $0.activeWakeSignals[signalKey] = wakeSignal }
        defer {
            stateBox.withLock { _ = $0.activeWakeSignals.removeValue(forKey: signalKey) }
            wakeSignal.closeWriter()
            close(wakeReadFD)
        }

        let requestID = UUID()
        let responseBox = LockedValueBox<SSHAgentResponse?>(nil)
        let coord = coordinator

        let signTask = Task.detached(priority: .userInitiated) {
            let response = await coord.enqueueSignRequest(
                requestID: requestID,
                keyBlob: keyBlob,
                payload: payload,
                peer: peer
            )
            responseBox.set(response)
            wakeSignal.wake()
        }

        return pollUntilSignResponse(
            clientFD: clientFD,
            wakeReadFD: wakeReadFD,
            responseBox: responseBox,
            signTask: signTask
        )
    }

    private func pollUntilSignResponse(
        clientFD: Int32,
        wakeReadFD: Int32,
        responseBox: LockedValueBox<SSHAgentResponse?>,
        signTask: Task<Void, Never>
    ) -> SSHAgentResponse? {
        while true {
            if let readyResponse = responseBox.get() {
                return readyResponse
            }
            if !stateBox.withLock({ $0.isRunning }) {
                signTask.cancel()
                return nil
            }

            var pollFDs = [
                pollfd(fd: clientFD, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0),
                pollfd(fd: wakeReadFD, events: Int16(POLLIN), revents: 0),
            ]
            let pollResult = poll(&pollFDs, 2, -1)
            if pollResult < 0 {
                if errno == EINTR { continue }
                signTask.cancel()
                return nil
            }

            if (pollFDs[1].revents & Int16(POLLIN | POLLHUP)) != 0 {
                UnixDomainSocketSupport.drainWakePipe(readFD: wakeReadFD)
                if let readyResponse = responseBox.get() {
                    return readyResponse
                }
            }
            if UnixDomainSocketSupport.isPeerDisconnected(clientFD: clientFD, revents: pollFDs[0].revents) {
                signTask.cancel()
                return nil
            }
        }
    }

    private func configureWakePipe(readFD: Int32, writeFD: Int32) {
        _ = fcntl(readFD, F_SETFL, O_NONBLOCK)
        _ = fcntl(writeFD, F_SETFL, O_NONBLOCK)
        _ = fcntl(readFD, F_SETFD, FD_CLOEXEC)
        _ = fcntl(writeFD, F_SETFD, FD_CLOEXEC)
    }

    private func readBlockingChunk(fd: Int32, buffer: inout [UInt8]) -> Int {
        while true {
            let bytesRead = read(fd, &buffer, buffer.count)
            if bytesRead < 0 {
                if errno == EINTR { continue }
                return -1
            }
            return bytesRead
        }
    }
}
