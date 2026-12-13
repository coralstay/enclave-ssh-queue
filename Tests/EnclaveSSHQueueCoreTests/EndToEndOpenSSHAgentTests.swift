// ---
// title: EndToEndOpenSSHAgentTests
// description: 실제 POSIX 유닉스 도메인 소켓 + macOS /usr/bin/ssh-add 및 ssh-keygen -Y sign/verify 종단간 통합 테스트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 자체 프로토콜 파서 테스트만으로는 OpenSSH 실물 바이너리와의 와이어 호환성(ECDSA mpint·SSHSIG·short read·피어 종료 감지)을
//   확신할 수 없으므로, 실제 macOS /usr/bin/ssh-add와 /usr/bin/ssh-keygen을 상대로 종단간 검증한다.
// [동작] 임시 유닉스 도메인 소켓에 SSHAgentSocketServer를 띄우고 ssh-add -L, 다중 ssh-keygen -Y sign/verify,
//   4바이트 분할 write, 클라이언트 강제 종료 자동 회수를 실측 검증한다.
// [확인] swift test 로 샌드박스 내부에서도 전수 통과를 확인한다.
// [한계] 테스트에서는 샌드박스 결정론성을 위해 InMemoryP256Signer(동일 OpenSSHECDSA 와이어 인코더 공유)를 사용한다.

import Darwin
import EnclaveSSHQueueCore
import Foundation
import Testing

private func runExternalProcess(
    executable: String,
    arguments: [String],
    environment: [String: String] = [:]
) throws -> (exitCode: Int32, stdout: String, stderr: String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    var env = ProcessInfo.processInfo.environment
    for (k, v) in environment { env[k] = v }
    proc.environment = env

    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    try proc.run()
    proc.waitUntilExit()

    let outStr = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    let errStr = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    return (proc.terminationStatus, outStr, errStr)
}

@Suite("End-to-End OpenSSH Interoperability")
struct EndToEndOpenSSHAgentTests {
    private func makeTempDir() throws -> URL {
        let dir = URL(fileURLWithPath: "/tmp/esq-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("Real /usr/bin/ssh-add -L and /usr/bin/ssh-keygen -Y sign/verify through 1-time unlock approval queue")
    func realSSHAddAndSSHKeygenSignVerifyThroughApprovalQueue() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let socketURL = tempDir.appendingPathComponent("agent.sock")
        let signer = try InMemoryP256Signer(name: "e2e-key", requiresBiometry: true)
        let unlocker = FakeBiometricUnlocker()
        let session = UnlockSessionManager(unlocker: unlocker)
        let coordinator = ApprovalQueueCoordinator(signer: signer, unlockSession: session)
        let server = SSHAgentSocketServer(socketURL: socketURL, coordinator: coordinator)
        try server.start()
        defer { server.stop() }

        let listResult = try runExternalProcess(
            executable: "/usr/bin/ssh-add",
            arguments: ["-L"],
            environment: ["SSH_AUTH_SOCK": socketURL.path]
        )
        #expect(listResult.exitCode == 0)
        #expect(listResult.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == signer.metadata.publicKeyOpenSSH)
        #expect(unlocker.callCount == 0)

        let pubURL = tempDir.appendingPathComponent("key.pub")
        let allowedSignersURL = tempDir.appendingPathComponent("allowed_signers")
        let file1 = tempDir.appendingPathComponent("msg1.txt")
        let file2 = tempDir.appendingPathComponent("msg2.txt")
        try (signer.metadata.publicKeyOpenSSH + "\n").write(to: pubURL, atomically: true, encoding: .utf8)
        try ("tester@example.com \(signer.metadata.publicKeyOpenSSH)\n").write(
            to: allowedSignersURL,
            atomically: true,
            encoding: .utf8
        )
        try "hello signed message 1\n".write(to: file1, atomically: true, encoding: .utf8)
        try "hello signed message 2\n".write(to: file2, atomically: true, encoding: .utf8)

        let socketPath = socketURL.path
        let signTask1 = Task.detached {
            try runExternalProcess(
                executable: "/usr/bin/ssh-keygen",
                arguments: ["-Y", "sign", "-f", pubURL.path, "-n", "git", file1.path],
                environment: ["SSH_AUTH_SOCK": socketPath]
            )
        }
        let signTask2 = Task.detached {
            try runExternalProcess(
                executable: "/usr/bin/ssh-keygen",
                arguments: ["-Y", "sign", "-f", pubURL.path, "-n", "git", file2.path],
                environment: ["SSH_AUTH_SOCK": socketPath]
            )
        }

        var pending: [PendingSignRequest] = []
        for _ in 0 ..< 100 {
            pending = await coordinator.snapshot().pending
            if pending.count == 2 { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        #expect(pending.count == 2)
        #expect(unlocker.callCount == 0)
        for req in pending {
            #expect(req.payloadSummary.badgeTitle == "SSHSIG 서명 (git)")
            #expect(req.peer.pid > 0)
        }

        _ = try await coordinator.unlock(duration: 120)
        #expect(unlocker.callCount == 1)

        let batchResult = await coordinator.approveAll()
        #expect(batchResult.approved == 2)
        #expect(batchResult.failed == 0)
        #expect(!batchResult.locked)
        #expect(unlocker.callCount == 1)

        let res1 = try await signTask1.value
        let res2 = try await signTask2.value
        #expect(res1.exitCode == 0)
        #expect(res2.exitCode == 0)

        for file in [file1, file2] {
            let sigFile = file.path + ".sig"
            let verifyProc = Process()
            verifyProc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            verifyProc.arguments = [
                "-Y", "verify",
                "-f", allowedSignersURL.path,
                "-I", "tester@example.com",
                "-n", "git",
                "-s", sigFile,
            ]
            verifyProc.standardInput = try FileHandle(forReadingFrom: file)
            let outPipe = Pipe()
            let errPipe = Pipe()
            verifyProc.standardOutput = outPipe
            verifyProc.standardError = errPipe
            try verifyProc.run()
            verifyProc.waitUntilExit()
            let outStr = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            #expect(verifyProc.terminationStatus == 0)
            #expect(outStr.contains("Good \"git\" signature"))
        }
    }

    @Test("Split 4-byte short-read succeeds and disconnected client auto-cancels over real Unix socket")
    func splitWriteShortReadAndClientDisconnectAutoCancellation() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let socketURL = tempDir.appendingPathComponent("agent.sock")
        let signer = try InMemoryP256Signer(name: "split-key", requiresBiometry: false)
        let coordinator = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: UnlockSessionManager(unlocker: FakeBiometricUnlocker())
        )
        let server = SSHAgentSocketServer(socketURL: socketURL, coordinator: coordinator)
        try server.start()
        defer { server.stop() }

        func connectUnixSocket() throws -> Int32 {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            try #require(fd >= 0)
            var addr = sockaddr_un()
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(socketURL.path.utf8)
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: bytes.count + 1) { dst in
                    for (i, b) in bytes.enumerated() { dst[i] = b }
                    dst[bytes.count] = 0
                }
            }
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sptr in
                    connect(fd, sptr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            try #require(rc == 0)
            return fd
        }

        var reqWriter = SSHBufferWriter()
        reqWriter.writeUInt8(SSHAgentOpcode.signRequest.rawValue)
        try reqWriter.writeBytes(signer.metadata.publicKeyBlob)
        try reqWriter.writeBytes(Data("split-payload".utf8))
        reqWriter.writeUInt32(0)
        let framedReq = try SSHAgentFrameBuffer.encodeFrame(reqWriter.data)

        let fdA = try connectUnixSocket()
        defer { close(fdA) }
        _ = Data(framedReq.prefix(4)).withUnsafeBytes { write(fdA, $0.baseAddress, 4) }
        try await Task.sleep(nanoseconds: 30_000_000)
        _ = Data(framedReq.dropFirst(4)).withUnsafeBytes { write(fdA, $0.baseAddress, $0.count) }

        var pendingA: [PendingSignRequest] = []
        for _ in 0 ..< 50 {
            pendingA = await coordinator.snapshot().pending
            if pendingA.count == 1 { break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        try #require(pendingA.count == 1)
        try await coordinator.approve(requestID: pendingA[0].id).get()

        var respBuf = [UInt8](repeating: 0, count: 512)
        let n = read(fdA, &respBuf, respBuf.count)
        #expect(n > 5)
        #expect(respBuf[4] == SSHAgentOpcode.signResponse.rawValue)

        let fdB = try connectUnixSocket()
        _ = framedReq.withUnsafeBytes { write(fdB, $0.baseAddress, $0.count) }
        for _ in 0 ..< 50 {
            if await coordinator.snapshot().pending.count == 1 { break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        #expect(await coordinator.snapshot().pending.count == 1)

        close(fdB)

        var afterClose = 1
        for _ in 0 ..< 50 {
            afterClose = await coordinator.snapshot().pending.count
            if afterClose == 0 { break }
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        #expect(afterClose == 0)
        #expect(await coordinator.snapshot().recentHistory.first?.outcome == .clientDisconnected)
    }
}
