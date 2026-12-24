// ---
// title: CLIBinaryAndGateE2ETests
// description: 3계층 실제 컴파일 바이너리(enclave-ssh-queue) 종단간 테스트 (ssh-gate execv 동일 PID 승계·거절·우회·blast·CLI 계약)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-24'
// ---
// [왜] 코어 라이브러리 단위 테스트만으로는 main.swift 인자 파싱·ssh-gate의 POSIX execv 동일 PID 유지·
//   실제 gate.sock -> agent.sock 2-프로세스 단일 티켓 왕복·blast 종료 코드 계약을 보장할 수 없다.
// [동작] 컴파일된 enclave-ssh-queue 디버그 바이너리를 실제 서브프로세스로 띄우고, 가짜 ssh 대역(ENCLAVE_SSH_QUEUE_SSH_BIN)과
//   실제 gate.sock·agent.sock·임시 Git 저장소로 전체 종단간 시나리오를 검증한다.
// [확인] swift test 로 3계층 실제 바이너리 종단간 테스트 전 항목 통과를 확인한다.
// [한계] 호스트의 /usr/bin/python3 및 /usr/bin/git이 필요하며 macOS 샌드박스 밖 유닉스 소켓 바인딩 환경에서 실행한다.

import Darwin
import EnclaveSSHQueueCore
import Foundation
import Testing

@Suite("Compiled CLI Binary & ssh-gate execv End-to-End")
struct CLIBinaryAndGateE2ETests {
    private static func locateBinary() throws -> URL {
        let fm = FileManager.default
        // 1) Check sibling of current test runner binary (works for both Swift Build and classic SwiftPM)
        let testExecURL = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
        var dir = testExecURL.deletingLastPathComponent()
        for _ in 0 ..< 5 {
            let candidate = dir.appendingPathComponent("enclave-ssh-queue")
            if fm.isExecutableFile(atPath: candidate.path) {
                return candidate
            }
            dir = dir.deletingLastPathComponent()
        }

        // 2) Walk from #filePath repo root into standard SwiftPM build directories
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let candidates = [
            repoRoot.appendingPathComponent(".build/out/Products/Debug/enclave-ssh-queue"),
            repoRoot.appendingPathComponent(".build/debug/enclave-ssh-queue"),
            repoRoot.appendingPathComponent(".build/arm64-apple-macosx/debug/enclave-ssh-queue"),
            repoRoot.appendingPathComponent(".build/x86_64-apple-macosx/debug/enclave-ssh-queue"),
            repoRoot.appendingPathComponent(".build/release/enclave-ssh-queue"),
        ]
        for cand in candidates where fm.isExecutableFile(atPath: cand.path) {
            return cand
        }
        throw NSError(
            domain: "CLIBinaryAndGateE2ETests",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "컴파일된 enclave-ssh-queue 바이너리를 찾지 못했습니다 (repoRoot=\(repoRoot.path))"]
        )
    }

    private static func runBinary(
        _ binaryURL: URL,
        args: [String],
        envOverrides: [String: String] = [:],
        cwd: URL? = nil
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = binaryURL
        proc.arguments = args
        if let cwd { proc.currentDirectoryURL = cwd }
        var env = ProcessInfo.processInfo.environment
        env["NO_COLOR"] = "1"
        for (key, value) in envOverrides { env[key] = value }
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        try? outPipe.fileHandleForWriting.close()
        try? errPipe.fileHandleForWriting.close()

        let outFD = outPipe.fileHandleForReading.fileDescriptor
        let errFD = errPipe.fileHandleForReading.fileDescriptor
        _ = fcntl(outFD, F_SETFL, fcntl(outFD, F_GETFL) | O_NONBLOCK)
        _ = fcntl(errFD, F_SETFL, fcntl(errFD, F_GETFL) | O_NONBLOCK)

        var stdoutData = Data()
        var stderrData = Data()
        var isOutOpen = true
        var isErrOpen = true
        var readBuffer = [UInt8](repeating: 0, count: 65_536)

        while isOutOpen || isErrOpen {
            var pollFDs: [pollfd] = []
            if isOutOpen { pollFDs.append(pollfd(fd: outFD, events: Int16(POLLIN | POLLHUP), revents: 0)) }
            if isErrOpen { pollFDs.append(pollfd(fd: errFD, events: Int16(POLLIN | POLLHUP), revents: 0)) }
            let readyCount = pollFDs.withUnsafeMutableBufferPointer { bufferPointer in
                poll(bufferPointer.baseAddress, nfds_t(bufferPointer.count), 500)
            }
            if readyCount < 0 {
                if errno == EINTR { continue }
                break
            }
            if readyCount == 0 { continue }
            for entry in pollFDs where entry.revents != 0 {
                while true {
                    let bytesRead = read(entry.fd, &readBuffer, readBuffer.count)
                    if bytesRead > 0 {
                        if entry.fd == outFD {
                            stdoutData.append(contentsOf: readBuffer[0 ..< bytesRead])
                        } else {
                            stderrData.append(contentsOf: readBuffer[0 ..< bytesRead])
                        }
                    } else if bytesRead == 0 {
                        if entry.fd == outFD { isOutOpen = false } else { isErrOpen = false }
                        break
                    } else if errno == EAGAIN || errno == EWOULDBLOCK {
                        break
                    } else if errno == EINTR {
                        continue
                    } else {
                        if entry.fd == outFD { isOutOpen = false } else { isErrOpen = false }
                        break
                    }
                }
            }
        }

        proc.waitUntilExit()
        return (
            proc.terminationStatus,
            String(decoding: stdoutData, as: UTF8.self),
            String(decoding: stderrData, as: UTF8.self)
        )
    }

    @Test("Real compiled `enclave-ssh-queue ssh-gate` waits on gate.sock, execv preserves exact PID, and completes agent.sock signing in 1 approval")
    func compiledBinarySSHGateRealExecvSamePIDHandoffToAgentSock() async throws {
        let binaryURL = try Self.locateBinary()
        let tmp = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("eq-e2e-gate-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        // Fake /usr/bin/ssh executable: connects to agent.sock over AF_UNIX and completes a real SSH_AGENTC_SIGN_REQUEST!
        let fakeSSHURL = tmp.appendingPathComponent("fake_ssh.py")
        let fakeSSHScript = """
        #!/usr/bin/env python3
        import os, socket, struct, sys

        def send_frame(sock, payload: bytes):
            sock.sendall(struct.pack(">I", len(payload)) + payload)

        def recv_exact(sock, n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    raise RuntimeError("EOF")
                buf.extend(chunk)
            return bytes(buf)

        def recv_frame(sock) -> bytes:
            length = struct.unpack(">I", recv_exact(sock, 4))[0]
            return recv_exact(sock, length)

        auth_sock = os.environ["SSH_AUTH_SOCK"]
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(auth_sock)

        # 1) SSH_AGENTC_REQUEST_IDENTITIES (11)
        send_frame(s, b"\\x0b")
        resp = recv_frame(s)
        assert resp[0] == 12, f"unexpected identities opcode: {resp[0]}"
        count = struct.unpack(">I", resp[1:5])[0]
        assert count >= 1, "no identities exposed"
        key_len = struct.unpack(">I", resp[5:9])[0]
        key_blob = resp[9:9 + key_len]

        # 2) SSH_AGENTC_SIGN_REQUEST (13) with exact same PID inherited across execv!
        challenge = b"git-userauth-challenge-via-execv"
        sign_req = (
            b"\\x0d"
            + struct.pack(">I", len(key_blob)) + key_blob
            + struct.pack(">I", len(challenge)) + challenge
            + struct.pack(">I", 0)
        )
        send_frame(s, sign_req)
        sign_resp = recv_frame(s)
        assert sign_resp[0] == 14, f"sign failed opcode={sign_resp[0]}"
        sig_len = struct.unpack(">I", sign_resp[1:5])[0]
        print(f"SIGNED_OK:{os.getpid()}:{sig_len}:{'|'.join(sys.argv[1:])}")
        """
        try fakeSSHScript.write(to: fakeSSHURL, atomically: true, encoding: .utf8)
        #expect(chmod(fakeSSHURL.path, 0o755) == 0)

        let clock = TestClock()
        let signer = try InMemoryP256Signer(name: "github-auth", approvalPolicy: .toggleClick)
        let unlock = UnlockSessionManager(unlocker: FakeBiometricUnlocker(), clock: { clock.now() })
        let store = try OutboxStore(databasePath: tmp.appendingPathComponent("outbox.db").path)
        let coord = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: unlock,
            outboxStore: store,
            resolveITermTitles: false,
            clock: { clock.now() }
        )

        let agentSockURL = tmp.appendingPathComponent("agent.sock")
        let gateSockURL = tmp.appendingPathComponent("gate.sock")
        let agentServer = SSHAgentSocketServer(
            socketURL: agentSockURL,
            coordinator: coord,
            identitiesProvider: { signer.listIdentities() }
        )
        let gateServer = PreConnectGateServer(socketURL: gateSockURL, coordinator: coord)
        try agentServer.start()
        try gateServer.start()
        defer {
            gateServer.stop()
            agentServer.stop()
        }

        // Launch the REAL compiled binary off Swift's cooperative pool (prevents 3-core CI pool starvation!)
        let procTask = Task {
            try await runOffCooperativePool {
                try Self.runBinary(
                    binaryURL,
                    args: ["ssh-gate", "-o", "BatchMode=yes", "git@github.com", "git-receive-pack 'coralstay/e2e.git'"],
                    envOverrides: [
                        "SSH_AUTH_SOCK": agentSockURL.path,
                        "ENCLAVE_SSH_QUEUE_GATE_SOCK": gateSockURL.path,
                        "ENCLAVE_SSH_QUEUE_SSH_BIN": fakeSSHURL.path,
                    ]
                )
            }
        }

        // Wait until gate request arrives in outbox
        var queuedReq: PendingSignRequest?
        for _ in 0 ..< 80 {
            if let first = (await coord.snapshot()).pending.first {
                queuedReq = first
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let req = try #require(queuedReq)
        #expect(req.requestKind == .preConnectGate)
        #expect(signer.signCount(for: signer.metadata.id) == 0)

        // Single Touch ID toggle ON + SINGLE approve() -> execv -> agent.sock signs automatically with 0 second prompts!
        _ = try await coord.unlockToggle()
        let approveRes = await coord.approve(requestID: req.id)
        if case .failure(let err) = approveRes {
            Issue.record("Unexpected approve failure: \(err)")
        }

        let procResult = try await procTask.value
        #expect(procResult.exitCode == 0, "stderr=\(procResult.stderr)")
        let trimmedOut = procResult.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(trimmedOut.hasPrefix("SIGNED_OK:\(req.peer.pid):"))
        #expect(trimmedOut.contains("git@github.com|git-receive-pack 'coralstay/e2e.git'"))
        #expect(signer.signCount(for: signer.metadata.id) == 1)

        let dbRec = try #require(try store.fetchRecord(id: req.id))
        #expect(dbRec.status == .approved)
    }

    @Test("Real compiled `enclave-ssh-queue ssh-gate` enforces rejection, bypasses `-V`, and falls through when daemon is stopped")
    func compiledBinarySSHGateRejectionBypassAndDaemonDownFallback() async throws {
        let binaryURL = try Self.locateBinary()
        let tmp = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("eq-e2e-rej-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let fakeSSHURL = tmp.appendingPathComponent("echo_ssh.py")
        try "#!/usr/bin/env python3\nimport sys\nprint('PASSTHROUGH:' + '|'.join(sys.argv[1:]))\n"
            .write(to: fakeSSHURL, atomically: true, encoding: .utf8)
        #expect(chmod(fakeSSHURL.path, 0o755) == 0)

        let signer = try InMemoryP256Signer(name: "github-auth", approvalPolicy: .toggleClick)
        let unlock = UnlockSessionManager(unlocker: FakeBiometricUnlocker())
        let coord = ApprovalQueueCoordinator(signer: signer, unlockSession: unlock, resolveITermTitles: false)
        let gateSockURL = tmp.appendingPathComponent("gate.sock")
        let gateServer = PreConnectGateServer(socketURL: gateSockURL, coordinator: coord)
        try gateServer.start()
        defer { gateServer.stop() }

        // 1) Bypass `-V` immediately executes fake SSH without touching gate queue
        let bypassRes = try Self.runBinary(
            binaryURL,
            args: ["ssh-gate", "-V"],
            envOverrides: [
                "ENCLAVE_SSH_QUEUE_GATE_SOCK": gateSockURL.path,
                "ENCLAVE_SSH_QUEUE_SSH_BIN": fakeSSHURL.path,
            ]
        )
        #expect(bypassRes.exitCode == 0)
        #expect(bypassRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "PASSTHROUGH:-V")
        #expect((await coord.snapshot()).pending.isEmpty)

        // 2) Rejection over real gate.sock exits 1 and NEVER runs fake SSH
        let rejectTask = Task {
            try await runOffCooperativePool {
                try Self.runBinary(
                    binaryURL,
                    args: ["ssh-gate", "git@github.com", "git-receive-pack 'coralstay/nope.git'"],
                    envOverrides: [
                        "ENCLAVE_SSH_QUEUE_GATE_SOCK": gateSockURL.path,
                        "ENCLAVE_SSH_QUEUE_SSH_BIN": fakeSSHURL.path,
                    ]
                )
            }
        }
        var targetID: UUID?
        for _ in 0 ..< 80 {
            if let first = (await coord.snapshot()).pending.first {
                targetID = first.id
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        await coord.reject(requestID: try #require(targetID))
        let rejRes = try await rejectTask.value
        #expect(rejRes.exitCode == 1)
        #expect(!rejRes.stdout.contains("PASSTHROUGH"))
        #expect(rejRes.stderr.contains("거절"))

        // 3) Daemon down (non-existent gate.sock) gracefully falls through to ssh
        let downRes = try Self.runBinary(
            binaryURL,
            args: ["ssh-gate", "git@github.com", "git-upload-pack 'coralstay/x.git'"],
            envOverrides: [
                "ENCLAVE_SSH_QUEUE_GATE_SOCK": tmp.appendingPathComponent("missing.sock").path,
                "ENCLAVE_SSH_QUEUE_SSH_BIN": fakeSSHURL.path,
            ]
        )
        #expect(downRes.exitCode == 0)
        #expect(downRes.stdout.contains("PASSTHROUGH:git@github.com|git-upload-pack 'coralstay/x.git'"))
    }

    @Test("SplitFeedbackFormatter emits all 3 split strategies, sanitizes newline/control-char injection, and enforces byte cap")
    func splitFeedbackFormatterStrategiesSanitizationAndByteCap() throws {
        let testKeyID = UUID()
        let baseDate = Date(timeIntervalSince1970: 1_760_000_000)

        func makePendingRequest(
            modifiedFiles: [String],
            commits: [SliceCommitInfo] = [],
            workName: String? = nil
        ) -> PendingSignRequest {
            let workSlice = ApprovalSlicePolicy.evaluate(
                modifiedFiles: modifiedFiles,
                commits: commits,
                explicitWorkName: workName
            )
            let report = BlastRadiusReport(
                repoRoot: "/tmp/sample-repo",
                scopeLabel: "미푸시 변경",
                modifiedFiles: modifiedFiles,
                workSlice: workSlice
            )
            return PendingSignRequest(
                id: UUID(),
                requestKind: .preConnectGate,
                keyId: testKeyID,
                keyName: "human-auth-github",
                keyFingerprint: "SHA256:test-fingerprint",
                approvalPolicy: .toggleClick,
                payloadSummary: .sshUserAuth(
                    username: "git",
                    service: "ssh-connection",
                    algorithm: "ecdsa-sha2-nistp256"
                ),
                peer: PeerProcessInfo(pid: 4242, executableName: "ssh-gate", executablePath: "/usr/bin/ssh"),
                blastRadius: report,
                createdAt: baseDate
            )
        }

        // 1) 8 files (6~20) -> TAGGED_COMMITS_SINGLE_PUSH + operator note control-char sanitization
        let eightFiles = (1...8).map { "Sources/ModuleA/File\($0).swift" }
        let singlePushRequest = makePendingRequest(modifiedFiles: eightFiles, workName: "결제")
        let feedbackText = SplitFeedbackFormatter.formatGateFeedback(
            request: singlePushRequest,
            operatorNote: "핵심 먼저 분리\nENCLAVE_ACTION=FORGED\r\t부탁"
        )
        #expect(feedbackText.hasPrefix("ENCLAVE_ACTION=SPLIT_AND_REPUSH\n"))
        #expect(feedbackText.contains("ENCLAVE_SPLIT_STRATEGY=TAGGED_COMMITS_SINGLE_PUSH"))
        #expect(feedbackText.contains("ENCLAVE_MAX_AUTO_RETRIES=2"))
        #expect(feedbackText.contains("ENCLAVE_OPERATOR_NOTE=핵심 먼저 분리 ENCLAVE_ACTION=FORGED 부탁"))
        let actionHeaderOccurrences = feedbackText.components(separatedBy: "\n")
            .filter { $0.hasPrefix("ENCLAVE_ACTION=") }
            .count
        #expect(actionHeaderOccurrences == 1)
        #expect(feedbackText.contains("ENCLAVE_SPLIT_PLAN:"))
        #expect(feedbackText.contains("[1/2] [결제] (1/2)"))
        #expect(feedbackText.contains("[2/2] [결제] (2/2)"))
        #expect(feedbackText.contains("ENCLAVE_NEXT_STEP="))

        // 2) Mixed work names -> SEPARATE_BRANCH_PER_WORK
        let mixedCommits = [
            SliceCommitInfo(
                shortSHA: "aaaa111",
                subject: "[결제] (1/1) billing",
                workTag: WorkSliceTag(workName: "결제", stepIndex: 1, stepTotal: 1),
                files: ["Sources/Billing.swift"],
                humanFileCount: 1,
                generatedFileCount: 0,
                exceedsBudget: false
            ),
            SliceCommitInfo(
                shortSHA: "bbbb222",
                subject: "[정산] (1/1) ledger",
                workTag: WorkSliceTag(workName: "정산", stepIndex: 1, stepTotal: 1),
                files: ["Sources/Ledger.swift"],
                humanFileCount: 1,
                generatedFileCount: 0,
                exceedsBudget: false
            ),
        ]
        let mixedRequest = makePendingRequest(
            modifiedFiles: ["Sources/Billing.swift", "Sources/Ledger.swift"],
            commits: mixedCommits
        )
        let mixedFeedback = SplitFeedbackFormatter.formatGateFeedback(request: mixedRequest)
        #expect(mixedFeedback.contains("ENCLAVE_SPLIT_STRATEGY=SEPARATE_BRANCH_PER_WORK"))

        // 3) >20 human files -> SEQUENTIAL_COMMIT_PUSH_OR_PR_SPLIT + strict byte bound
        let fortyFiles = (1...40).map { "Sources/VeryLongModuleDirectoryName/ComponentFileNumber\($0).swift" }
        let oversizedRequest = makePendingRequest(modifiedFiles: fortyFiles)
        let boundedFeedback = SplitFeedbackFormatter.formatGateFeedback(
            request: oversizedRequest,
            maxMessageBytes: 1200
        )
        #expect(boundedFeedback.contains("ENCLAVE_SPLIT_STRATEGY=SEQUENTIAL_COMMIT_PUSH_OR_PR_SPLIT"))
        #expect(boundedFeedback.contains("ENCLAVE_NEXT_STEP="))
        #expect(boundedFeedback.contains("생략"))
        #expect(boundedFeedback.utf8.count <= 1400)
    }

    @Test("Real compiled `enclave-ssh-queue ssh-gate` split request exits 3, prints structured ENCLAVE_ACTION plan, and persists SPLIT_REQUESTED")
    func compiledBinarySSHGateSplitRequestReturnsExit3AndStructuredPlan() async throws {
        let binaryURL = try Self.locateBinary()
        let temporaryDirectory = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("eq-e2e-split-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let repositoryDirectory = temporaryDirectory.appendingPathComponent("repo", isDirectory: true)
        try FileManager.default.createDirectory(at: repositoryDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: temporaryDirectory) }

        func runGit(_ arguments: [String]) throws {
            let gitProcess = Process()
            gitProcess.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            gitProcess.arguments = ["-C", repositoryDirectory.path, "-c", "commit.gpgsign=false"] + arguments
            gitProcess.standardOutput = FileHandle.nullDevice
            gitProcess.standardError = FileHandle.nullDevice
            try gitProcess.run()
            gitProcess.waitUntilExit()
            #expect(gitProcess.terminationStatus == 0)
        }

        try runGit(["init", "-b", "main"])
        try runGit(["config", "user.name", "Tester"])
        try runGit(["config", "user.email", "tester@example.com"])
        try "baseline\n".write(
            to: repositoryDirectory.appendingPathComponent("README.md"),
            atomically: true,
            encoding: .utf8
        )
        try runGit(["add", "README.md"])
        try runGit(["commit", "-m", "chore: baseline"])

        // Create 8 new files in 1 commit so workSlice.exceedsBudget == true (4+4 split)
        let sourcesDirectory = repositoryDirectory.appendingPathComponent("Sources/Core", isDirectory: true)
        try FileManager.default.createDirectory(at: sourcesDirectory, withIntermediateDirectories: true)
        for fileNumber in 1...8 {
            let sourceFileURL = sourcesDirectory.appendingPathComponent("Feature\(fileNumber).swift")
            try "public func feature\(fileNumber)() -> Int { \(fileNumber) }\n"
                .write(to: sourceFileURL, atomically: true, encoding: .utf8)
        }
        try runGit(["add", "Sources"])
        try runGit(["commit", "-m", "feat: [게이트] large 8-file commit"])

        let fakeSSHURL = temporaryDirectory.appendingPathComponent("echo_ssh.py")
        try "#!/usr/bin/env python3\nimport sys\nprint('PASSTHROUGH:' + '|'.join(sys.argv[1:]))\n"
            .write(to: fakeSSHURL, atomically: true, encoding: .utf8)
        #expect(chmod(fakeSSHURL.path, 0o755) == 0)

        let signer = try InMemoryP256Signer(name: "human-auth-github", approvalPolicy: .toggleClick)
        let unlockManager = UnlockSessionManager(unlocker: FakeBiometricUnlocker())
        let outboxStore = try OutboxStore(databasePath: temporaryDirectory.appendingPathComponent("outbox.db").path)
        let coordinator = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: unlockManager,
            outboxStore: outboxStore,
            resolveITermTitles: false
        )
        let gateSocketURL = temporaryDirectory.appendingPathComponent("gate.sock")
        let gateServer = PreConnectGateServer(socketURL: gateSocketURL, coordinator: coordinator)
        try gateServer.start()
        defer { gateServer.stop() }

        let gateProcessTask = Task {
            try await runOffCooperativePool {
                try Self.runBinary(
                    binaryURL,
                    args: ["ssh-gate", "git@github.com", "git-receive-pack 'coralstay/split-e2e.git'"],
                    envOverrides: [
                        "ENCLAVE_SSH_QUEUE_GATE_SOCK": gateSocketURL.path,
                        "ENCLAVE_SSH_QUEUE_SSH_BIN": fakeSSHURL.path,
                    ],
                    cwd: repositoryDirectory
                )
            }
        }

        // Wait until request arrives AND background blast radius enrichment populates the 8 modified files
        var pendingRequest: PendingSignRequest?
        for _ in 0 ..< 160 {
            if let firstRequest = (await coordinator.snapshot()).pending.first,
               firstRequest.blastRadius.modifiedFiles.count >= 8
            {
                pendingRequest = firstRequest
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let targetRequest = try #require(pendingRequest)
        #expect(targetRequest.requestKind == .preConnectGate)
        #expect(targetRequest.blastRadius.isLargeChange())

        let splitResult = await coordinator.requestSplit(
            requestID: targetRequest.id,
            operatorNote: "핵심 로직과 테스트를 나눠 주세요"
        )
        if case let .failure(error) = splitResult {
            Issue.record("Unexpected requestSplit failure: \(error)")
        }

        let gateResult = try await gateProcessTask.value
        #expect(gateResult.exitCode == 3)
        #expect(!gateResult.stdout.contains("PASSTHROUGH"))
        #expect(gateResult.stderr.contains("ENCLAVE_ACTION=SPLIT_AND_REPUSH"))
        #expect(gateResult.stderr.contains("ENCLAVE_KEY=human-auth-github"))
        #expect(gateResult.stderr.contains("ENCLAVE_SPLIT_STRATEGY=TAGGED_COMMITS_SINGLE_PUSH"))
        #expect(gateResult.stderr.contains("ENCLAVE_OPERATOR_NOTE=핵심 로직과 테스트를 나눠 주세요"))
        #expect(gateResult.stderr.contains("ENCLAVE_SPLIT_PLAN:"))
        #expect(gateResult.stderr.contains("[1/2] [게이트] (1/2)"))
        #expect(gateResult.stderr.contains("[2/2] [게이트] (2/2)"))
        #expect(gateResult.stderr.contains("ENCLAVE_NEXT_STEP="))

        let fetchedRecord = try outboxStore.fetchRecord(id: targetRequest.id)
        let persistedRecord = try #require(fetchedRecord)
        #expect(persistedRecord.status == .splitRequested)
        #expect(persistedRecord.failureReason?.contains("분할 요청:") == true)
        #expect((await coordinator.snapshot()).recentHistory.first?.outcome == .splitRequested)
    }

    @Test("Real compiled CLI contract: --help, --version, unknown flag exit 2, blast --json & --fail-on-large exit 3, outbox --pending --json, status --json")
    func compiledBinaryCLIContractBlastOutboxKeysAndInvalidFlags() throws {
        let binaryURL = try Self.locateBinary()
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("eq-cli-contract-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        // --help & --version & unknown flag
        let helpRes = try Self.runBinary(binaryURL, args: ["--help"])
        #expect(helpRes.exitCode == 0)
        #expect(helpRes.stdout.contains("ssh-gate"))
        #expect(helpRes.stdout.contains("blast"))
        #expect(helpRes.stdout.contains("identity"))

        let verRes = try Self.runBinary(binaryURL, args: ["--version"])
        #expect(verRes.exitCode == 0)
        #expect(verRes.stdout.contains("enclave-ssh-queue 0.6.0"))

        let badRes = try Self.runBinary(binaryURL, args: ["--definitely-unknown-flag"])
        #expect(badRes.exitCode == 2)

        // Setup small Git repo for `blast` CLI verification
        func git(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            p.arguments = ["-C", tmp.path, "-c", "commit.gpgsign=false"] + args
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            p.waitUntilExit()
            #expect(p.terminationStatus == 0)
        }
        try git(["init", "-b", "main"])
        try git(["config", "user.name", "Test User"])
        try git(["config", "user.email", "test@example.com"])
        try "def computeDiscount(x):\n    return x * 0.9\n".write(to: tmp.appendingPathComponent("price.py"), atomically: true, encoding: .utf8)
        try "from price import computeDiscount\nval = computeDiscount(100)\n".write(to: tmp.appendingPathComponent("cart.py"), atomically: true, encoding: .utf8)
        try git(["add", "."])
        try git(["commit", "-m", "feat: discount"])

        let blastJSONRes = try Self.runBinary(binaryURL, args: ["blast", "--repo", tmp.path, "--head", "--json"])
        #expect(blastJSONRes.exitCode == 0)
        let blastObj = try #require(
            try JSONSerialization.jsonObject(with: Data(blastJSONRes.stdout.utf8)) as? [String: Any]
        )
        #expect((blastObj["modified_files"] as? [String])?.contains("price.py") == true)
        #expect((blastObj["modified_symbols"] as? [String])?.contains("computeDiscount") == true)
        #expect((blastObj["large_change"] as? Bool) == false)

        // Soft-budget --fail-on-large exits 3 when threshold exceeded
        let failLargeRes = try Self.runBinary(
            binaryURL,
            args: ["blast", "--repo", tmp.path, "--head", "--max-files", "0", "--fail-on-large"]
        )
        #expect(failLargeRes.exitCode == 3)
        #expect(failLargeRes.stdout.contains("경고: 대규모 변경 임계치 초과"))

        // outbox --pending --json against isolated data-dir
        let dataDir = tmp.appendingPathComponent("data", isDirectory: true)
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        let outboxRes = try Self.runBinary(binaryURL, args: ["outbox", "--data-dir", dataDir.path, "--pending", "--json"])
        #expect(outboxRes.exitCode == 0)
        #expect(outboxRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "[\n\n]" || outboxRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "[]")

        // status --json against missing socket exits 1 with valid JSON
        let statusRes = try Self.runBinary(
            binaryURL,
            args: ["status", "--socket", dataDir.appendingPathComponent("none.sock").path, "--json"]
        )
        #expect(statusRes.exitCode == 1)
        let statusObj = try #require(
            try JSONSerialization.jsonObject(with: Data(statusRes.stdout.utf8)) as? [String: Any]
        )
        #expect((statusObj["running"] as? Bool) == false)
        #expect((statusObj["gate_running"] as? Bool) == false)
    }

    @Test("Real compiled CLI `blast` and `diff` enforce --work, --plan-split, --opt=val, --, TOCTOU immunity, and strict exit codes")
    func compiledBinaryBlastAndDiffHardenedContracts() throws {
        let binaryURL = try Self.locateBinary()
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-cli-diff-\(UUID().uuidString)", isDirectory: true)
        let repo = tmp.appendingPathComponent("repo", isDirectory: true)
        let nonGit = tmp.appendingPathComponent("not-a-repo", isDirectory: true)
        try FileManager.default.createDirectory(at: repo, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: nonGit, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        func git(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            p.arguments = ["-C", repo.path, "-c", "commit.gpgsign=false"] + args
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            p.waitUntilExit()
            #expect(p.terminationStatus == 0)
        }
        try git(["init", "-b", "main"])
        try git(["config", "user.name", "Test User"])
        try git(["config", "user.email", "test@example.com"])

        try "def compute_tax(x):\n    return x * 0.1\n".write(to: repo.appendingPathComponent("ledger.py"), atomically: true, encoding: .utf8)
        try "from ledger import compute_tax\nprint(compute_tax(100))\n".write(to: repo.appendingPathComponent("caller.py"), atomically: true, encoding: .utf8)
        try "DASH = 1\n".write(to: repo.appendingPathComponent("-dash-file.py"), atomically: true, encoding: .utf8)
        try git(["add", "."])
        try git(["commit", "-m", "chore: baseline"])
        try git(["update-ref", "refs/remotes/origin/main", "HEAD"])

        try "def compute_tax(x):\n    return x * 0.2\n".write(to: repo.appendingPathComponent("ledger.py"), atomically: true, encoding: .utf8)
        try "DASH = 2\n".write(to: repo.appendingPathComponent("-dash-file.py"), atomically: true, encoding: .utf8)
        try git(["add", "."])
        try git(["commit", "-m", "feat: [cli-slice] (1/2) update tax"])

        try "EXTRA = 1\n".write(to: repo.appendingPathComponent("extra.py"), atomically: true, encoding: .utf8)
        try git(["add", "."])
        try git(["commit", "-m", "feat: [cli-slice] (2/2) add extra"])

        // Tamper working tree after commit to verify compiled CLI `diff` TOCTOU defense
        try "def compute_tax(x):\n    return 999999\n".write(to: repo.appendingPathComponent("ledger.py"), atomically: true, encoding: .utf8)

        // 1. blast --unpushed --json with --plan-split and --max-files=4 (`--opt=val` syntax)
        let blastRes = try Self.runBinary(
            binaryURL,
            args: ["blast", "--repo=\(repo.path)", "--unpushed", "--plan-split", "--max-files=4", "--json"]
        )
        #expect(blastRes.exitCode == 0)
        let rawBlastObj = try JSONSerialization.jsonObject(with: Data(blastRes.stdout.utf8)) as? [String: Any]
        let blastJSON = try #require(rawBlastObj)
        #expect((blastJSON["work_tag"] as? String) == "[cli-slice] 1~2/2")
        #expect((blastJSON["base_ref"] as? String)?.count == 40)
        #expect((blastJSON["head_ref"] as? String)?.count == 40)
        #expect((blastJSON["commits"] as? [[String: Any]])?.count == 2)
        #expect((blastJSON["suggested_splits"] as? [[String: Any]])?.isEmpty == false)
        #expect((blastJSON["analysis_tier"] as? String) == "AST")
        #expect((blastJSON["max_depth"] as? Int) == 1)
        #expect((blastJSON["call_graph_providers"] as? [String])?.contains("python-ast") == true)

        let depth2Res = try Self.runBinary(
            binaryURL,
            args: ["blast", "--repo=\(repo.path)", "--unpushed", "--depth=2", "--json"]
        )
        #expect(depth2Res.exitCode == 0)
        let depth2JSON = try #require(try JSONSerialization.jsonObject(with: Data(depth2Res.stdout.utf8)) as? [String: Any])
        #expect((depth2JSON["max_depth"] as? Int) == 2)

        // 2. Non-Git directory exits 1; bad flags / conflicting scopes exit 2
        let nonGitBlast = try Self.runBinary(binaryURL, args: ["blast", "--repo", nonGit.path])
        #expect(nonGitBlast.exitCode == 1)
        #expect((try Self.runBinary(binaryURL, args: ["blast", "--repo", repo.path, "--max-files", "abc"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["blast", "--repo", repo.path, "--max-files", "-1"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["blast", "--repo", repo.path, "--depth", "3"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["blast", "--repo", repo.path, "--depth", "0"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["blast", "--repo", repo.path, "--staged", "--head"])).exitCode == 2)

        // 3. diff --stdout TOCTOU safe, `--ref` mode, and `--` leading-dash filename!
        let diffStdout = try Self.runBinary(
            binaryURL,
            args: ["diff", "ledger.py", "--repo", repo.path, "--unpushed", "--stdout"]
        )
        #expect(diffStdout.exitCode == 0)
        #expect(diffStdout.stdout.contains("return x * 0.2"))
        #expect(!diffStdout.stdout.contains("999999"))

        let diffRef = try Self.runBinary(
            binaryURL,
            args: ["diff", "caller.py", "--repo", repo.path, "--unpushed", "--ref", "--stdout"]
        )
        #expect(diffRef.exitCode == 0)
        #expect(diffRef.stdout.contains("compute_tax(100)"))

        let diffDash = try Self.runBinary(
            binaryURL,
            args: ["diff", "--repo", repo.path, "--unpushed", "--stdout", "--", "-dash-file.py"]
        )
        #expect(diffDash.exitCode == 0)
        #expect(diffDash.stdout.contains("DASH = 2"))

        // 4. Security & error exit codes on `diff`
        #expect((try Self.runBinary(binaryURL, args: ["diff", "../etc/passwd", "--repo", repo.path, "--stdout"])).exitCode == 1)
        #expect((try Self.runBinary(binaryURL, args: ["diff", "does-not-exist.py", "--repo", repo.path, "--unpushed", "--stdout"])).exitCode == 1)
        #expect((try Self.runBinary(binaryURL, args: ["diff", "ledger.py", "--repo", nonGit.path, "--stdout"])).exitCode == 1)
        #expect((try Self.runBinary(binaryURL, args: ["diff", "ledger.py", "--repo", repo.path, "--viewer", "builtin"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["diff", "ledger.py", "--repo", repo.path, "--viewer", "invalid"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["diff"])).exitCode == 2)
    }

    @Test("Compiled CLI binary supports daily/all outbox history past 100 and outbox prune preserving active pending rows")
    func compiledCLIOutboxDailyAllAndPruneEndToEnd() throws {
        let binaryURL = try Self.locateBinary()
        let tempDataDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-cli-outbox-prune-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDataDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDataDir) }

        let databaseURL = OutboxStore.defaultDatabaseURL(baseDirectory: tempDataDir)
        let outboxStore = try OutboxStore(databasePath: databaseURL.path)
        let nowDate = Date()
        let todayStart = Calendar.current.startOfDay(for: nowDate)
        let todayDayString = AuditLogCalendarWindow.formatLocalDay(todayStart)
        let yesterdayNoon = todayStart.addingTimeInterval(-12 * 3_600)
        let fortyFiveDaysAgo = nowDate.addingTimeInterval(-45 * 86_400)
        let dummyKeyID = UUID()

        func makeRecord(status: OutboxStatus, timestamp: Date, summary: String) -> OutboxRecord {
            OutboxRecord(
                id: UUID(),
                status: status,
                keyId: dummyKeyID,
                keyName: "human-auth-github",
                keyFingerprint: "SHA256:testfingerprint",
                keyPolicy: .toggleClick,
                summaryTitle: "SSH 인증",
                summaryDetail: summary,
                commandSummary: "git push",
                workingDirectory: "/tmp/repo",
                sessionID: "cli-session",
                terminalWindow: "iTerm2",
                callerKind: "antigravity",
                peerPID: 1001,
                peerLabel: "ssh(1001)",
                reasonSummary: summary,
                createdAt: timestamp,
                updatedAt: timestamp
            )
        }

        for itemIndex in 0 ..< 115 {
            let entryDate = todayStart.addingTimeInterval(Double(itemIndex * 10 + 10))
            try outboxStore.insert(makeRecord(status: .approved, timestamp: entryDate, summary: "today-\(itemIndex)"))
        }
        for itemIndex in 0 ..< 3 {
            let entryDate = yesterdayNoon.addingTimeInterval(Double(itemIndex * 60))
            try outboxStore.insert(makeRecord(status: .autoApproved, timestamp: entryDate, summary: "yesterday-\(itemIndex)"))
        }
        for itemIndex in 0 ..< 2 {
            let entryDate = fortyFiveDaysAgo.addingTimeInterval(Double(itemIndex * 60))
            try outboxStore.insert(makeRecord(status: .rejected, timestamp: entryDate, summary: "old-\(itemIndex)"))
        }
        try outboxStore.insert(makeRecord(status: .enqueued, timestamp: fortyFiveDaysAgo, summary: "active-pending"))

        // 1) --date returns all 115 entries for today (no 100 cap)
        let dailyResult = try Self.runBinary(
            binaryURL,
            args: ["outbox", "--data-dir", tempDataDir.path, "--date", todayDayString, "--json"]
        )
        #expect(dailyResult.exitCode == 0)
        let dailyRaw = try JSONSerialization.jsonObject(with: Data(dailyResult.stdout.utf8))
        let dailyRows = try #require(dailyRaw as? [[String: Any]])
        #expect(dailyRows.count == 115)

        // 2) --all returns all 120 completed entries (115 + 3 + 2), excluding active ENQUEUED
        let allResult = try Self.runBinary(
            binaryURL,
            args: ["outbox", "--data-dir", tempDataDir.path, "--all", "--json"]
        )
        #expect(allResult.exitCode == 0)
        let allRaw = try JSONSerialization.jsonObject(with: Data(allResult.stdout.utf8))
        let allRows = try #require(allRaw as? [[String: Any]])
        #expect(allRows.count == 120)

        // 3) outbox prune --older-than-days 30 deletes only the 2 old completed rows
        let prune30Result = try Self.runBinary(
            binaryURL,
            args: ["outbox", "prune", "--data-dir", tempDataDir.path, "--older-than-days", "30", "--json"]
        )
        #expect(prune30Result.exitCode == 0)
        let prune30Raw = try JSONSerialization.jsonObject(with: Data(prune30Result.stdout.utf8))
        let prune30JSON = try #require(prune30Raw as? [String: Any])
        #expect((prune30JSON["deleted_count"] as? Int) == 2)
        #expect((prune30JSON["remaining_completed_count"] as? Int) == 118)

        // 4) outbox prune --all-completed deletes all remaining 118 completed rows while keeping active pending row
        let pruneAllResult = try Self.runBinary(
            binaryURL,
            args: ["outbox", "prune", "--data-dir", tempDataDir.path, "--all-completed", "--json"]
        )
        #expect(pruneAllResult.exitCode == 0)
        let pruneAllRaw = try JSONSerialization.jsonObject(with: Data(pruneAllResult.stdout.utf8))
        let pruneAllJSON = try #require(pruneAllRaw as? [String: Any])
        #expect((pruneAllJSON["deleted_count"] as? Int) == 118)
        #expect((pruneAllJSON["remaining_completed_count"] as? Int) == 0)

        let pendingResult = try Self.runBinary(
            binaryURL,
            args: ["outbox", "--data-dir", tempDataDir.path, "--pending", "--json"]
        )
        #expect(pendingResult.exitCode == 0)
        let pendingRaw = try JSONSerialization.jsonObject(with: Data(pendingResult.stdout.utf8))
        let pendingRows = try #require(pendingRaw as? [[String: Any]])
        #expect(pendingRows.count == 1)

        // 5) Argument validation errors exit 2
        #expect((try Self.runBinary(binaryURL, args: ["outbox", "prune", "--data-dir", tempDataDir.path])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["outbox", "prune", "--data-dir", tempDataDir.path, "--older-than-days", "0"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["outbox", "prune", "--data-dir", tempDataDir.path, "--older-than-days", "30", "--all-completed"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["outbox", "--data-dir", tempDataDir.path, "--date", "not-a-date"])).exitCode == 2)
        #expect((try Self.runBinary(binaryURL, args: ["serve", "--audit-retention-days", "-1"])).exitCode == 2)
    }
}
