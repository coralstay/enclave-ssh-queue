// ---
// title: QueuePolicyBlastAndStressTests
// description: 1~2계층 테스트 스위트 (토글 OFF 잠금 정책·다국어/64KiB 파이프 폭발 반경·10중 동시 경합·게이트 만료·연결 상한)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] 토글 OFF 시 승인·거절 전면 차단 정책, 다국어 함수 선언 및 64KiB 초과 대용량 diff 파이프 비교착,
//   다중 요청 동시 승인 경합(중복 서명 0건), 게이트 티켓 30초 만료 회수, 소켓 연결 상한을 자동 회귀 테스트로 고정한다.
// [동작] 순수 QueueActionPolicy 상태 표, 다국어/대용량 임시 Git 저장소, 10중 병렬 TaskGroup 경합, 모의 시계 만료,
//   제한된 maxConcurrentConnections 유닉스 소켓으로 전 경계 불변식을 검증한다.
// [확인] swift test 로 1~2계층 전 항목 결정론적 통과를 확인한다.
// [한계] 실제 물리 Touch ID 시트 및 Apple Secure Enclave 실하드웨어 호출은 4계층 make smoke-host로 분리한다.

import Darwin
import EnclaveSSHQueueCore
import Foundation
import Testing

@Suite("Queue Action Policy, Multilingual/Large Blast Radius & Concurrency Stress")
struct QueuePolicyBlastAndStressTests {
    @Test("QueueActionPolicy strictly blocks all approve/reject while toggle is OFF, allows read-only refresh, and guards screen/popover lock")
    func queueActionPolicyStrictToggleOffAndScreenLockGuards() {
        let lockedState = UnlockSessionState(isUnlocked: false, isAuthenticating: false, isToggleMode: true)
        let authInFlightState = UnlockSessionState(isUnlocked: false, isAuthenticating: true, isToggleMode: true)
        let unlockedState = UnlockSessionState(
            isUnlocked: true,
            isAuthenticating: false,
            isToggleMode: true,
            unlockedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )

        // 1) Toggle OFF -> ALL approve/reject/split actions blocked with exact guidance; refresh allowed!
        for action in [OutboxUserAction.approve, .reject, .requestSplit, .approveAll, .rejectAll] {
            let verdict = QueueActionPolicy.evaluate(action: action, unlockState: lockedState)
            #expect(!verdict.isAllowed)
            #expect(verdict.blockedReason == QueueActionPolicy.toggleOffGuidance)
        }
        #expect(QueueActionPolicy.evaluate(action: .refresh, unlockState: lockedState, isRefreshing: false).isAllowed)
        #expect(!QueueActionPolicy.evaluate(action: .refresh, unlockState: lockedState, isRefreshing: true).isAllowed)

        // 2) Touch ID authenticating -> ALL approve/reject/split blocked with authenticatingGuidance
        for action in [OutboxUserAction.approve, .reject, .requestSplit, .approveAll, .rejectAll] {
            let verdict = QueueActionPolicy.evaluate(action: action, unlockState: authInFlightState)
            #expect(!verdict.isAllowed)
            #expect(verdict.blockedReason == QueueActionPolicy.authenticatingGuidance)
        }

        // 3) Toggle ON -> ALL 5 actions allowed (refresh still blocked while in-progress)
        for action in OutboxUserAction.allCases {
            #expect(QueueActionPolicy.evaluate(action: action, unlockState: unlockedState, isRefreshing: false).isAllowed)
        }
        #expect(!QueueActionPolicy.evaluate(action: .refresh, unlockState: unlockedState, isRefreshing: true).isAllowed)

        // 4) Popover close must NEVER lock while Touch ID sheet is authenticating (focus steal protection)
        #expect(!QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: authInFlightState, lockOnClose: true))
        #expect(!QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: lockedState, lockOnClose: true))
        #expect(!QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: unlockedState, lockOnClose: false))
        #expect(QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: unlockedState, lockOnClose: true))

        // 5) Screen lock / sleep locks BOTH unlocked and in-flight authenticating sessions (Fail-Closed)
        #expect(QueueActionPolicy.shouldAutoLockOnScreenEvent(unlockState: unlockedState, lockOnScreenLock: true))
        #expect(QueueActionPolicy.shouldAutoLockOnScreenEvent(unlockState: authInFlightState, lockOnScreenLock: true))
        #expect(!QueueActionPolicy.shouldAutoLockOnScreenEvent(unlockState: lockedState, lockOnScreenLock: true))
        #expect(!QueueActionPolicy.shouldAutoLockOnScreenEvent(unlockState: unlockedState, lockOnScreenLock: false))
    }

    @Test("BlastRadiusAnalyzer extracts TS/Go/Rust/Java/Kotlin symbols, cuts strictly at 1-depth (excludes 2/3-depth & .bak/binary/>512KiB), and flags large changes")
    func blastRadiusMultilingualAndDepthCutoff() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-multi-blast-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        func writeFile(_ rel: String, _ content: String) throws {
            let url = tmp.appendingPathComponent(rel)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try content.write(to: url, atomically: true, encoding: .utf8)
        }

        // Pure multilingual declaration extraction checks
        #expect(BlastRadiusAnalyzer.extractDeclarationSymbol(from: "export const calculateMargin = (v: number) => v * 1.1") == "calculateMargin")
        #expect(BlastRadiusAnalyzer.extractDeclarationSymbol(from: "func (s *Ledger) ReconcileBatch(id string) error {") == "ReconcileBatch")
        #expect(BlastRadiusAnalyzer.extractDeclarationSymbol(from: "pub fn verify_enclave_sig(buf: &[u8]) -> bool {") == "verify_enclave_sig")
        #expect(BlastRadiusAnalyzer.extractDeclarationSymbol(from: "public BigDecimal settleInvoice(String id) {") == "settleInvoice")
        #expect(BlastRadiusAnalyzer.extractDeclarationSymbol(from: "fun computeDailyLimit(userId: Long): Long {") == "computeDailyLimit")

        // Multi-depth graph: utils.ts -> service_d1.ts (1-depth) -> handler_d2.ts (2-depth) -> route_d3.ts (3-depth)
        try writeFile("src/utils.ts", "export const calculateMargin = (v: number) => v * 1.25;\n")
        try writeFile("src/service_d1.ts", "export const runPricing = (v: number) => calculateMargin(v);\n")
        try writeFile("src/handler_d2.ts", "export const handleCheckout = () => runPricing(100);\n")
        try writeFile("src/route_d3.ts", "export const routeOrder = () => handleCheckout();\n")
        try writeFile("src/quarantined.ts.bak", "calculateMargin(999);\n")
        // > 512 KiB file should be skipped safely
        let huge = String(repeating: "// padding\n", count: 55_000) + "calculateMargin(1);\n"
        try writeFile("src/huge_generated.ts", huge)

        let fakeDiff = """
        diff --git a/src/utils.ts b/src/utils.ts
        --- a/src/utils.ts
        +++ b/src/utils.ts
        @@ -1,1 +1,1 @@
        -export const calculateMargin = (v: number) => v * 1.10;
        +export const calculateMargin = (v: number) => v * 1.25;
        """
        let syms = BlastRadiusAnalyzer.extractModifiedSymbols(diffText: fakeDiff, repoRoot: tmp.path)
        #expect(syms["src/utils.ts"] == ["calculateMargin"])

        let report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tmp.path,
            scopeLabel: "커밋 스테이지",
            modifiedFiles: ["src/utils.ts"],
            modifiedSymbolsByFile: syms,
            candidateFiles: [
                "src/utils.ts",
                "src/service_d1.ts",
                "src/handler_d2.ts",
                "src/route_d3.ts",
                "src/quarantined.ts.bak",
                "src/huge_generated.ts",
            ]
        )

        #expect(report.referencingFiles == ["src/service_d1.ts"])
        #expect(!report.referencingFiles.contains("src/handler_d2.ts"))
        #expect(!report.referencingFiles.contains("src/route_d3.ts"))
        #expect(!report.referencingFiles.contains("src/quarantined.ts.bak"))
        #expect(!report.referencingFiles.contains("src/huge_generated.ts"))

        // Soft-budget large change warning checks
        #expect(!report.isLargeChange())
        #expect(report.warningLabel == nil)
        #expect(report.isLargeChange(maxModifiedFiles: 0, maxReferencingFiles: 15))
        #expect(report.isLargeChange(maxModifiedFiles: 8, maxReferencingFiles: 0))

        let bigReport = BlastRadiusReport(
            repoRoot: tmp.path,
            scopeLabel: "미푸시 커밋",
            modifiedFiles: (1 ... 9).map { "f\($0).swift" },
            modifiedSymbols: ["fnA"],
            referencingFiles: (1 ... 16).map { "r\($0).swift" }
        )
        #expect(bigReport.isLargeChange())
        #expect(bigReport.warningLabel?.contains("대규모 변경 주의") == true)
    }

    @Test("BlastRadiusAnalyzer handles >120 KiB git diff without macOS 64 KiB pipe buffer deadlock")
    func blastRadiusLargeDiffOver64KiBDoesNotDeadlockPipe() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-bigdiff-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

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

        try "def computeMegaBatch(n):\n    return n\n".write(
            to: tmp.appendingPathComponent("engine.py"),
            atomically: true,
            encoding: .utf8
        )
        try "from engine import computeMegaBatch\nprint(computeMegaBatch(42))\n".write(
            to: tmp.appendingPathComponent("caller.py"),
            atomically: true,
            encoding: .utf8
        )
        try git(["add", "."])
        try git(["commit", "-m", "init"])

        // Create a >120 KiB diff (well past macOS 64 KiB pipe buffer!) modifying computeMegaBatch
        var bigLines: [String] = ["def computeMegaBatch(n):"]
        for i in 0 ..< 2_400 {
            bigLines.append("    _pad_\(i) = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx_\(i)'")
        }
        bigLines.append("    return n * 2")
        try (bigLines.joined(separator: "\n") + "\n").write(
            to: tmp.appendingPathComponent("engine.py"),
            atomically: true,
            encoding: .utf8
        )
        try git(["add", "engine.py"])
        try git(["commit", "-m", "feat: large diff over 120KiB"])

        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .head)
        #expect(report.modifiedFiles == ["engine.py"])
        #expect(report.modifiedSymbols.contains("computeMegaBatch"))
        #expect(report.referencingFiles == ["caller.py"])
    }

    @Test("10 concurrent requests racing approveAll and individual approve sign each request strictly once")
    func concurrentTenRequestsApproveAllAndDoubleClickSingleSignInvariant() async throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-stress-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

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

        let total = 10
        let ids = (0 ..< total).map { _ in UUID() }
        var enqueueTasks: [Task<SSHAgentResponse, Never>] = []
        for (i, id) in ids.enumerated() {
            let blob = signer.metadata.publicKeyBlob
            let peer = PeerProcessInfo(pid: Int32(5000 + i), executableName: "ssh", executablePath: "/usr/bin/ssh")
            enqueueTasks.append(Task {
                await coord.enqueueSignRequest(
                    requestID: id,
                    keyBlob: blob,
                    payload: Data("concurrent-payload-\(i)".utf8),
                    peer: peer
                )
            })
        }

        // Wait for all 10 to enqueue
        for _ in 0 ..< 50 {
            if (await coord.snapshot()).pending.count == total { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect((await coord.snapshot()).pending.count == total)

        _ = try await coord.unlockToggle()

        // Race approveAll() + duplicate approveAll() + individual approve() calls simultaneously!
        await withTaskGroup(of: Void.self) { group in
            group.addTask { _ = await coord.approveAll() }
            group.addTask { _ = await coord.approveAll() }
            for id in ids {
                group.addTask { _ = await coord.approve(requestID: id) }
            }
        }

        var succeeded = 0
        for task in enqueueTasks {
            if case let .signResponse(sig) = await task.value, !sig.isEmpty {
                succeeded += 1
            }
        }
        #expect(succeeded == total)
        #expect(signer.signCount(for: signer.metadata.id) == total)
        #expect((await coord.snapshot()).pending.isEmpty)

        let persisted = try store.fetchRecentAll(limit: 20)
        #expect(persisted.filter { $0.status == .approved }.count == total)
    }

    @Test("Expired pre-connect gate grants sweep to FAILED after TTL and socket server enforces maxConcurrentConnections Fail-Closed")
    func gateGrantExpirySweepAndSocketConnectionLimit() async throws {
        let tmp = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("eq-exp-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let clock = TestClock()
        let signer = try InMemoryP256Signer(name: "github-auth", approvalPolicy: .toggleClick)
        let unlock = UnlockSessionManager(unlocker: FakeBiometricUnlocker(), clock: { clock.now() })
        let store = try OutboxStore(databasePath: tmp.appendingPathComponent("outbox.db").path)
        let coord = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: unlock,
            outboxStore: store,
            gateGrantTTLSeconds: 5.0,
            resolveITermTitles: false,
            clock: { clock.now() }
        )

        // 1) Approve a gate request, then advance clock past 5s TTL without ssh connecting
        let gateID = UUID()
        let selfPeer = PeerProcessInfo(pid: getpid(), executableName: "enclave-ssh-queue", executablePath: "/usr/local/bin/enclave-ssh-queue")
        let gateTask = Task {
            await coord.enqueuePreConnectGate(
                requestID: gateID,
                hostSummary: "git@github.com",
                remoteCommand: "git-receive-pack 'coralstay/ttl.git'",
                peer: selfPeer
            )
        }
        try await Task.sleep(nanoseconds: 30_000_000)
        _ = try await coord.unlockToggle()
        _ = await coord.approve(requestID: gateID)
        let reply = await gateTask.value
        #expect(reply.decision == .approved)

        // Advance past 5s TTL -> snapshot sweeps expired grant to FAILED
        clock.advance(by: 6.0)
        _ = await coord.snapshot()
        let expiredRec = try #require(try store.fetchRecord(id: gateID))
        #expect(expiredRec.status == .failed)

        // Late sign request from same PID must NOT reuse expired grant (must enqueue normally)
        let lateID = UUID()
        let lateTask = Task {
            await coord.enqueueSignRequest(
                requestID: lateID,
                keyBlob: signer.metadata.publicKeyBlob,
                payload: Data("late-after-ttl".utf8),
                peer: selfPeer
            )
        }
        try await Task.sleep(nanoseconds: 30_000_000)
        #expect((await coord.snapshot()).pending.contains(where: { $0.id == lateID }))
        await coord.reject(requestID: lateID)
        #expect(await lateTask.value == .failure)

        // 2) SSHAgentSocketServer maxConcurrentConnections = 2 rejects 3rd simultaneous connection Fail-Closed
        let sockURL = tmp.appendingPathComponent("limit.sock")
        let server = SSHAgentSocketServer(
            socketURL: sockURL,
            coordinator: coord,
            identitiesProvider: { signer.listIdentities() },
            maxConcurrentConnections: 2
        )
        try server.start()
        defer { server.stop() }

        func connectRaw() -> Int32 {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return -1 }
            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_un()
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(sockURL.path.utf8)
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
            guard rc == 0 else { close(fd); return -1 }
            return fd
        }

        let fd1 = connectRaw()
        let fd2 = connectRaw()
        defer {
            if fd1 >= 0 { close(fd1) }
            if fd2 >= 0 { close(fd2) }
        }
        #expect(fd1 >= 0 && fd2 >= 0)
        try await Task.sleep(nanoseconds: 40_000_000)

        // 3rd connection should be closed immediately by server (EOF on read)
        let fd3 = connectRaw()
        defer { if fd3 >= 0 { close(fd3) } }
        if fd3 >= 0 {
            let reqFrame = try SSHAgentFrameBuffer.encodeFrame(Data([SSHAgentOpcode.requestIdentities.rawValue]))
            _ = reqFrame.withUnsafeBytes { write(fd3, $0.baseAddress, $0.count) }
            var buf = [UInt8](repeating: 0, count: 64)
            var pfd = pollfd(fd: fd3, events: Int16(POLLIN | POLLHUP), revents: 0)
            let prc = poll(&pfd, 1, 1_000)
            #expect(prc > 0)
            let n = read(fd3, &buf, buf.count)
            #expect(n <= 0)
        }
    }
}
