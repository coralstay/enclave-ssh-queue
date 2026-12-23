// ---
// title: IdentityAndReasonContextTests
// description: 범용 identity 키 관리 모듈(init·apply·verify·멱등성·AI 혼입 차단)과 아웃박스 한줄 사유·링크·DB 마이그레이션 검증 테스트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] 사람·기계 GitHub 키 관리 모듈의 비파괴 갱신·바이트 멱등성·권한 분리 불변식과,
//   아웃박스 한줄 사유·클릭 링크(Git·Antigravity·Claude Code)·v0.2→v0.3 스키마 마이그레이션 회귀를 차단한다.
// [동작] 임시 HOME·가짜 SQLite v0.2 DB·가짜 세션 JSONL·인메모리 P-256 키 저장소로 전 계층을 결정론적으로 검증한다.
// [확인] swift test 로 전 항목 통과를 확인한다.
// [한계] 실제 GitHub API(gh ssh-key add) 호출과 Apple Secure Enclave 칩 호출은 호스트 실측 범위다.

import CryptoKit
import Darwin
import EnclaveSSHQueueCore
import Foundation
import SQLite3
import Testing

private final class InMemoryIdentityKeyStore: IdentityKeyProvisioning, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [ManagedKeyMetadata] = []
    private var privByID: [UUID: P256.Signing.PrivateKey] = [:]

    func createKey(name: String, approvalPolicy: KeyApprovalPolicy) throws -> ManagedKeyMetadata {
        lock.lock()
        defer { lock.unlock() }
        let priv = P256.Signing.PrivateKey()
        let blob = try OpenSSHECDSA.encodePublicKeyBlob(x963PublicKey: priv.publicKey.x963Representation)
        let line = OpenSSHECDSA.formatAuthorizedKeyLine(publicKeyBlob: blob, comment: "\(name)@enclave-ssh-queue")
        let fp = OpenSSHECDSA.fingerprintSHA256(publicKeyBlob: blob)
        let meta = ManagedKeyMetadata(
            id: UUID(),
            name: name,
            fingerprint: fp,
            publicKeyBlob: blob,
            publicKeyOpenSSH: line,
            approvalPolicy: approvalPolicy,
            createdAt: Date()
        )
        keys.append(meta)
        privByID[meta.id] = priv
        return meta
    }

    func listIdentities() -> [SSHPublicIdentity] {
        lock.lock()
        defer { lock.unlock() }
        return keys.map { SSHPublicIdentity(keyBlob: $0.publicKeyBlob, comment: "\($0.name)@enclave-ssh-queue") }
    }

    func listKeys() -> [ManagedKeyMetadata] {
        lock.lock()
        defer { lock.unlock() }
        return keys
    }

    func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata? {
        lock.lock()
        defer { lock.unlock() }
        return keys.first { $0.publicKeyBlob == publicKeyBlob }
    }

    func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        lock.lock()
        guard let priv = privByID[keyId] else {
            lock.unlock()
            throw KeyStoreError.keyNotFound(keyId.uuidString)
        }
        lock.unlock()
        let sig = try priv.signature(for: payload)
        return try OpenSSHECDSA.encodeSignatureBlob(rawSignature64Bytes: sig.rawRepresentation)
    }
}

@Suite("Identity Lifecycle & Outbox Reason/Link Context")
struct IdentityAndReasonContextTests {
    @Test("Identity init, non-destructive apply, byte-idempotency, and human-signers leak guard")
    func testIdentityLifecycleAndSecurityInvariant() throws {
        let tmpHome = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-identity-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpHome, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpHome) }

        let sshDir = tmpHome.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)

        // Pre-populate historical allowed_signers and ssh/config outside managed blocks
        let historicalSigner = "human valid-before=\"20261101\",namespaces=\"git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY\n"
        let allowedURL = sshDir.appendingPathComponent("allowed_signers")
        try historicalSigner.write(to: allowedURL, atomically: true, encoding: .utf8)

        let existingSSH = "Host my-vm\n  HostName 10.0.0.2\n"
        let sshConfigURL = sshDir.appendingPathComponent("config")
        try existingSSH.write(to: sshConfigURL, atomically: true, encoding: .utf8)

        let humanSignersURL = tmpHome.appendingPathComponent(".config/human-signers")
        let sockURL = tmpHome.appendingPathComponent("agent.sock")
        let manager = IdentityManager(homeDirectory: tmpHome, socketURL: sockURL)
        let store = InMemoryIdentityKeyStore()

        // 1) Init declarative profile
        let profile = IdentityProfile.defaultProfile(
            humanSigningPolicy: .toggleClick,
            agentNames: ["ai-antigravity", "ai-claude-code"],
            humanSignersPath: humanSignersURL.path
        )
        _ = try manager.initProfile(profile)

        // Reject human auth/signing with auto-sign (Fail-Closed)
        let badProfile = IdentityProfile(identities: [
            IdentitySpec(
                name: "git-signing",
                role: .humanSigning,
                policy: .autoSign,
                principal: "human",
                publicKeyFilename: "bad.pub"
            ),
        ])
        #expect(throws: IdentityManagerError.self) {
            try manager.validateProfile(badProfile)
        }

        // 2) First apply creates 4 keys, exports .pub, preserves historical lines
        let fixedNow = Date(timeIntervalSince1970: 1_797_465_600)
        let firstReport = try manager.apply(keyStore: store, dryRun: false, now: fixedNow)
        #expect(firstReport.createdKeys.count == 4)
        #expect(firstReport.existingKeys.isEmpty)
        #expect(firstReport.warnings.isEmpty)

        let allowedAfter = try String(contentsOf: allowedURL, encoding: .utf8)
        #expect(allowedAfter.contains("AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEY"))
        #expect(allowedAfter.contains(IdentityManager.allowedSignersBegin))
        #expect(allowedAfter.contains("human valid-after="))
        #expect(allowedAfter.contains("ai-antigravity valid-after="))
        #expect(allowedAfter.contains("ai-claude-code valid-after="))

        let sshAfter = try String(contentsOf: sshConfigURL, encoding: .utf8)
        #expect(sshAfter.contains("Host my-vm"))
        #expect(sshAfter.contains("IdentityAgent \"\(sockURL.path)\""))

        // 3) Verify passes all checks including zero AI leak in human-signers
        let verifyOK = try manager.verify(keyStore: store)
        #expect(verifyOK.ok == true)
        let allPassed = verifyOK.checks.allSatisfy(\.passed)
        #expect(allPassed)

        // 4) Second apply is strictly byte-idempotent
        let allowedBytes1 = try Data(contentsOf: allowedURL)
        let sshBytes1 = try Data(contentsOf: sshConfigURL)
        let secondReport = try manager.apply(keyStore: store, dryRun: false, now: fixedNow.addingTimeInterval(86_400))
        #expect(secondReport.createdKeys.isEmpty)
        #expect(secondReport.existingKeys.count == 4)
        #expect(secondReport.updatedFiles.isEmpty)
        #expect(try Data(contentsOf: allowedURL) == allowedBytes1)
        #expect(try Data(contentsOf: sshConfigURL) == sshBytes1)

        // 5) Injecting an agent fingerprint into human-signers must FAIL verify (Fail-Closed)
        let aiKey = try #require(store.listKeys().first { $0.name == "ai-antigravity" })
        let existingHS = try String(contentsOf: humanSignersURL, encoding: .utf8)
        try (existingHS + aiKey.fingerprint + "\n").write(to: humanSignersURL, atomically: true, encoding: .utf8)
        let verifyLeaked = try manager.verify(keyStore: store)
        #expect(verifyLeaked.ok == false)
        let leakCheck = try #require(verifyLeaked.checks.first { $0.check == "human-signers:no-agent-leak" })
        #expect(leakCheck.passed == false)
    }

    @Test("PeerProcessInspector extracts LLM session 1-line reason, GitHub link, and blocks unsafe URL schemes")
    func testReasonSummaryAndLinksExtraction() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-reason-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        // 1) Unsafe URL schemes must be rejected
        #expect(PeerProcessInspector.sanitizeLinkURL("javascript:alert(1)").isEmpty)
        #expect(PeerProcessInspector.sanitizeLinkURL("data:text/html,hi").isEmpty)
        #expect(PeerProcessInspector.sanitizeLinkURL("https://github.com/coralstay/enclave-ssh-queue/tree/main") == "https://github.com/coralstay/enclave-ssh-queue/tree/main")
        #expect(PeerProcessInspector.remoteToWebURL("git@github.com:coralstay/enclave-ssh-queue.git", branch: "main") == "https://github.com/coralstay/enclave-ssh-queue/tree/main")

        // 2) Fake Git repository metadata (pure file read, zero subprocess)
        let repoDir = tmp.appendingPathComponent("demo-repo", isDirectory: true)
        let gitDir = repoDir.appendingPathComponent(".git/logs", isDirectory: true)
        try FileManager.default.createDirectory(at: gitDir, withIntermediateDirectories: true)
        try "ref: refs/heads/main\n".write(to: repoDir.appendingPathComponent(".git/HEAD"), atomically: true, encoding: .utf8)
        try "[remote \"origin\"]\n\turl = git@github.com:example-org/demo-repo.git\n"
            .write(to: repoDir.appendingPathComponent(".git/config"), atomically: true, encoding: .utf8)
        try "0000 1111 user <u@e> 1700000000 +0000\tcommit: feat: release v0.3.0 identity module\n"
            .write(to: gitDir.appendingPathComponent("HEAD"), atomically: true, encoding: .utf8)

        let gitCtx = PeerProcessInspector.resolveGitContext(workingDirectory: repoDir.path)
        #expect(gitCtx.repoLabel == "demo-repo")
        #expect(gitCtx.branch == "main")
        #expect(gitCtx.remoteWebURL == "https://github.com/example-org/demo-repo/tree/main")
        #expect(gitCtx.latestCommitSubject == "feat: release v0.3.0 identity module")

        // 3) Antigravity transcript.jsonl link resolution + path traversal guard (never scrapes plaintext chat)
        let convID = "abc12345-6789-4000-8000-000000000001"
        let agyLogDir = tmp.appendingPathComponent(".gemini/antigravity-cli/brain/\(convID)/.system_generated/logs", isDirectory: true)
        try FileManager.default.createDirectory(at: agyLogDir, withIntermediateDirectories: true)
        let agyLine = """
        {"type":"USER_INPUT","source":"USER_EXPLICIT","content":"<USER_REQUEST>\\nv0.3.0 릴리스 푸시해줘\\n</USER_REQUEST><ADDITIONAL_METADATA>ignore</ADDITIONAL_METADATA>"}
        """
        try (agyLine + "\n").write(to: agyLogDir.appendingPathComponent("transcript.jsonl"), atomically: true, encoding: .utf8)

        let agyRes = PeerProcessInspector.resolveAntigravitySessionContext(conversationID: convID, homeDirectory: tmp)
        #expect(agyRes.promptSummary.isEmpty)
        #expect(agyRes.transcriptURL.hasPrefix("file://"))
        let traversalRes = PeerProcessInspector.resolveAntigravitySessionContext(conversationID: "../../etc/passwd", homeDirectory: tmp)
        #expect(traversalRes.promptSummary.isEmpty && traversalRes.transcriptURL.isEmpty)

        // 4) Claude Code session .jsonl link resolution (never scrapes plaintext chat)
        let claudeID = "sess-9999-claude"
        let claudeDir = tmp.appendingPathComponent(".claude/projects/-tmp-demo", isDirectory: true)
        try FileManager.default.createDirectory(at: claudeDir, withIntermediateDirectories: true)
        let claudeLine = """
        {"type":"user","message":{"role":"user","content":"테스트 통과 후 origin main으로 푸시"}}
        """
        try (claudeLine + "\n").write(to: claudeDir.appendingPathComponent("\(claudeID).jsonl"), atomically: true, encoding: .utf8)
        let claudeRes = PeerProcessInspector.resolveClaudeSessionContext(sessionID: claudeID, homeDirectory: tmp)
        #expect(claudeRes.promptSummary.isEmpty)
        #expect(claudeRes.transcriptURL.hasPrefix("file://"))

        // 5) Deterministic Git-only reason summary ignores caller/chat overrides and embeds sensitive path tags
        let sensitiveReport = BlastRadiusReport(
            repoRoot: repoDir.path,
            scopeLabel: "미푸시 커밋",
            modifiedFiles: [
                ".github/workflows/ci.yml",
                "Sources/Security/AuthGuard.swift",
                "infra/main.tf",
                "db/migrations/001_init.sql",
                "Package.swift",
            ],
            referencingFiles: ["Tests/AuthGuardTests.swift"]
        )
        #expect(sensitiveReport.sensitivePathCategories == ["보안·인증", "CI", "인프라", "DB·SQL", "빌드·의존성"])
        #expect(sensitiveReport.compactScopeSummary == "수정 5개 · 1-depth 1개 · [민감: 보안·인증·CI·인프라·DB·SQL·빌드·의존성]")

        let combined = PeerProcessInspector.buildReasonSummary(
            explicitReason: "README 오타 1줄만 고쳤습니다",
            llmPrompt: "v0.3.0 릴리스 푸시해줘",
            gitRepo: gitCtx.repoLabel,
            gitBranch: gitCtx.branch,
            gitCommit: gitCtx.latestCommitSubject,
            commandSummary: "git push origin main",
            blastRadius: sensitiveReport
        )
        #expect(!combined.contains("README 오타 1줄만 고쳤습니다"))
        #expect(!combined.contains("v0.3.0 릴리스 푸시해줘"))
        #expect(combined.contains("demo-repo (main)"))
        #expect(combined.contains("feat: release v0.3.0 identity module"))
        #expect(combined.contains("수정 5개"))
        #expect(combined.contains("[민감: 보안·인증·CI·인프라·DB·SQL·빌드·의존성]"))
    }

    @Test("OutboxStore migrates legacy v0.2 SQLite schema and writes atomic pending-summary snapshot")
    func testOutboxSchemaMigrationAndPendingSnapshot() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-outbox-mig-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let dbURL = tmp.appendingPathComponent("outbox.db")
        // Create legacy v0.2 table WITHOUT reason_summary / context_link_url / session_link_url
        var rawDB: OpaquePointer?
        #expect(sqlite3_open(dbURL.path, &rawDB) == SQLITE_OK)
        let legacySQL = """
        CREATE TABLE outbox_requests (
            id TEXT PRIMARY KEY, status TEXT NOT NULL, key_id TEXT NOT NULL, key_name TEXT NOT NULL,
            key_fingerprint TEXT NOT NULL, key_policy TEXT NOT NULL, summary_title TEXT NOT NULL,
            summary_detail TEXT NOT NULL, command_summary TEXT NOT NULL, working_directory TEXT NOT NULL,
            session_id TEXT NOT NULL, terminal_window TEXT NOT NULL, caller_kind TEXT NOT NULL,
            peer_pid INTEGER NOT NULL, peer_label TEXT NOT NULL, created_at REAL NOT NULL,
            updated_at REAL NOT NULL, failure_reason TEXT
        );
        INSERT INTO outbox_requests VALUES (
            '\(UUID().uuidString)', 'APPROVED', '\(UUID().uuidString)', 'github-auth', 'SHA256:old',
            'toggle-click', 'SSH 인증', 'git@github.com', 'git push', '~/repo', 'agy:11111111',
            'iTerm2', 'Antigravity', 100, 'ssh (PID 100)', 1700000000, 1700000001, NULL
        );
        """
        #expect(sqlite3_exec(rawDB, legacySQL, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(rawDB)

        // Opening with v0.3 OutboxStore auto-migrates and keeps legacy row intact
        let store = try OutboxStore(databasePath: dbURL.path)
        let legacyRows = try store.fetchRecentAll(limit: 10)
        #expect(legacyRows.count == 1)
        #expect(legacyRows[0].reasonSummary == "")

        // Insert new v0.3 record with reason + links and write pending snapshot
        let rec = OutboxRecord(
            id: UUID(),
            status: .enqueued,
            keyId: UUID(),
            keyName: "github-auth",
            keyFingerprint: "SHA256:new",
            keyPolicy: .toggleClick,
            summaryTitle: "SSH 사용자 인증",
            summaryDetail: "git@github.com",
            commandSummary: "git push origin main",
            workingDirectory: "~/githubs/enclave-ssh-queue",
            sessionID: "agy:4158f7c7",
            terminalWindow: "iTerm2 창 #1",
            callerKind: "Antigravity",
            peerPID: 200,
            peerLabel: "ssh (PID 200)",
            reasonSummary: "요청: \"v0.3.0 출시\" · 최신 커밋: feat: identity module",
            contextLinkURL: "https://github.com/coralstay/enclave-ssh-queue/tree/main",
            sessionLinkURL: "file:///tmp/transcript.jsonl",
            createdAt: Date(),
            updatedAt: Date()
        )
        try store.insert(rec)
        let pending = try store.fetchPending(limit: 10)
        #expect(pending.count == 1)
        #expect(pending[0].reasonSummary.contains("v0.3.0 출시"))
        #expect(pending[0].contextLinkURL == "https://github.com/coralstay/enclave-ssh-queue/tree/main")
        #expect(pending[0].sessionLinkURL == "file:///tmp/transcript.jsonl")

        store.writePendingSummarySnapshot(pending)
        let md = try String(contentsOf: tmp.appendingPathComponent("pending-summary.md"), encoding: .utf8)
        #expect(md.contains("v0.3.0 출시"))
        #expect(md.contains("https://github.com/coralstay/enclave-ssh-queue/tree/main"))
        #expect(md.contains("file:///tmp/transcript.jsonl"))
    }

    @Test("BlastRadiusAnalyzer tracks all referencing files, ignores .bak/self, and formats button badge")
    func testBlastRadiusAnalysisAndPersistence() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-blast-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp.appendingPathComponent("Sources/Core", isDirectory: true), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: tmp.appendingPathComponent("Sources/CLI", isDirectory: true), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: tmp.appendingPathComponent("Tests", isDirectory: true), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        try "public struct LedgerEngine {}\n".write(
            to: tmp.appendingPathComponent("Sources/Core/LedgerEngine.swift"),
            atomically: true,
            encoding: .utf8
        )
        try "import Core\nlet engine = LedgerEngine()\n".write(
            to: tmp.appendingPathComponent("Sources/CLI/Runner.swift"),
            atomically: true,
            encoding: .utf8
        )
        try "func testLedger() { _ = LedgerEngine() }\n".write(
            to: tmp.appendingPathComponent("Tests/LedgerTests.swift"),
            atomically: true,
            encoding: .utf8
        )
        try "let unrelated = LedgerEngineExtended()\n".write(
            to: tmp.appendingPathComponent("Sources/CLI/Unrelated.swift"),
            atomically: true,
            encoding: .utf8
        )
        try "LedgerEngine backup\n".write(
            to: tmp.appendingPathComponent("Sources/CLI/Runner.swift.bak"),
            atomically: true,
            encoding: .utf8
        )

        let candidates = [
            "Sources/Core/LedgerEngine.swift",
            "Sources/CLI/Runner.swift",
            "Tests/LedgerTests.swift",
            "Sources/CLI/Unrelated.swift",
            "Sources/CLI/Runner.swift.bak",
        ]
        let report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tmp.path,
            scopeLabel: "미푸시 커밋",
            modifiedFiles: ["Sources/Core/LedgerEngine.swift"],
            candidateFiles: candidates
        )
        #expect(report.modifiedFiles == ["Sources/Core/LedgerEngine.swift"])
        #expect(report.referencingFiles == ["Sources/CLI/Runner.swift", "Tests/LedgerTests.swift"])
        #expect(!report.referencingFiles.contains("Sources/CLI/Unrelated.swift"))
        #expect(!report.referencingFiles.contains("Sources/CLI/Runner.swift.bak"))
        #expect(report.buttonBadge == "수정 1 · 1-depth 2")
        #expect(report.summaryLine.contains("1-depth 참조 2개"))

        // Function-level 1-depth test: file A (generic name utils.py) modifies computeSettlementFee(),
        // file B calls computeSettlementFee() WITHOUT mentioning utils.py -> MUST be caught (1-depth);
        // file C only calls wrapperInB() -> MUST NOT be included (2-depth strictly cut!).
        try FileManager.default.createDirectory(at: tmp.appendingPathComponent("py", isDirectory: true), withIntermediateDirectories: true)
        try """
        def untouchedHelper():
            return 0

        def computeSettlementFee(amount):
            return amount * 0.03
        """.write(to: tmp.appendingPathComponent("py/utils.py"), atomically: true, encoding: .utf8)
        try """
        def wrapperInB(v):
            return computeSettlementFee(v) + 10
        """.write(to: tmp.appendingPathComponent("py/billing_service.py"), atomically: true, encoding: .utf8)
        try """
        def depthTwoController():
            return wrapperInB(100)
        """.write(to: tmp.appendingPathComponent("py/depth_two_controller.py"), atomically: true, encoding: .utf8)

        let fakeDiff = """
        diff --git a/py/utils.py b/py/utils.py
        --- a/py/utils.py
        +++ b/py/utils.py
        @@ -4,1 +4,2 @@ def computeSettlementFee(amount):
        -    return amount * 0.02
        +    return amount * 0.03
        """
        let extracted = BlastRadiusAnalyzer.extractModifiedSymbols(diffText: fakeDiff, repoRoot: tmp.path)
        #expect(extracted["py/utils.py"] == ["computeSettlementFee"])

        let fnReport = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tmp.path,
            scopeLabel: "미푸시 커밋",
            modifiedFiles: ["py/utils.py"],
            modifiedSymbolsByFile: extracted,
            candidateFiles: ["py/utils.py", "py/billing_service.py", "py/depth_two_controller.py"]
        )
        #expect(fnReport.modifiedSymbols == ["computeSettlementFee"])
        #expect(fnReport.referencingFiles == ["py/billing_service.py"])
        #expect(!fnReport.referencingFiles.contains("py/depth_two_controller.py"))
        #expect(fnReport.buttonBadge == "수정 1 · 함수 1 · 1-depth 1")
        let firstImpact = try #require(fnReport.impacts.first)
        #expect(firstImpact.references.first?.matchedSymbols == ["computeSettlementFee()"])

        // Verify OutboxStore updateBlastRadius persists compact summary while redacting raw JSON blob on disk
        let dbURL = tmp.appendingPathComponent("outbox.db")
        let store = try OutboxStore(databasePath: dbURL.path)
        let reqID = UUID()
        let rec = OutboxRecord(
            id: reqID,
            status: .enqueued,
            keyId: UUID(),
            keyName: "github-auth",
            keyFingerprint: "SHA256:test",
            keyPolicy: .toggleClick,
            summaryTitle: "SSH 사용자 인증",
            summaryDetail: "git@github.com",
            commandSummary: "git push origin main",
            workingDirectory: tmp.path,
            sessionID: "agy:12345678",
            terminalWindow: "iTerm2",
            callerKind: "Antigravity",
            peerPID: 101,
            peerLabel: "ssh (PID 101)",
            blastRadiusJSON: "{\"secret\":\"must-not-persist\"}",
            createdAt: Date(),
            updatedAt: Date()
        )
        try store.insert(rec)
        let afterInsert = try #require(try store.fetchRecord(id: reqID))
        #expect(afterInsert.blastRadiusJSON.isEmpty)
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let jsonStr = String(decoding: try enc.encode(report), as: UTF8.self)
        try store.updateBlastRadius(id: reqID, summary: report.summaryLine, json: jsonStr, at: Date())
        let fetched = try #require(try store.fetchRecord(id: reqID))
        #expect(fetched.blastRadiusSummary == report.summaryLine)
        #expect(fetched.blastRadiusJSON.isEmpty)

        // pending-summary.json must also redact blastRadiusJSON on disk
        store.writePendingSummarySnapshot([rec])
        let snapshotJSON = try String(contentsOf: tmp.appendingPathComponent("pending-summary.json"), encoding: .utf8)
        #expect(!snapshotJSON.contains("must-not-persist"))
    }

    @Test("PreConnectGateServer handles real Unix socket approval, single-use PID grant handoff, lock revocation, and rejection")
    func preConnectGateSingleUseTicketLockRevocationAndRealSocket() async throws {
        // 1) Pure CLI flag parsing & bypass checks
        #expect(PreConnectGateClient.shouldBypassGate(sshArgs: ["-V"], environment: [:]))
        #expect(PreConnectGateClient.shouldBypassGate(sshArgs: ["-G", "github.com"], environment: [:]))
        #expect(PreConnectGateClient.shouldBypassGate(sshArgs: ["-O", "check", "git@github.com"], environment: [:]))
        #expect(PreConnectGateClient.shouldBypassGate(sshArgs: ["git@github.com", "git-receive-pack"], environment: ["ENCLAVE_SSH_QUEUE_BYPASS_GATE": "1"]))
        #expect(!PreConnectGateClient.shouldBypassGate(sshArgs: ["-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-receive-pack 'coralstay/x.git'"], environment: [:]))

        let parsed = PreConnectGateClient.extractHostAndCommand(from: ["-o", "BatchMode=yes", "-p", "22", "git@github.com", "git-receive-pack 'coralstay/x.git'"])
        #expect(parsed.host == "git@github.com")
        #expect(parsed.remoteCommand == "git-receive-pack 'coralstay/x.git'")

        // 2) Live Unix domain socket PreConnectGateServer + single-use PID grant handoff
        let tmpDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
            .appendingPathComponent("eq-gate-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let clock = TestClock()
        let signer = try InMemoryP256Signer(name: "github-auth", approvalPolicy: .toggleClick)
        let unlocker = FakeBiometricUnlocker()
        let unlock = UnlockSessionManager(unlocker: unlocker, clock: { clock.now() })
        let store = try OutboxStore(databasePath: tmpDir.appendingPathComponent("outbox.db").path)
        let coord = ApprovalQueueCoordinator(
            signer: signer,
            unlockSession: unlock,
            outboxStore: store,
            gateGrantTTLSeconds: 30.0,
            resolveITermTitles: false,
            clock: { clock.now() }
        )

        let gateSocketURL = tmpDir.appendingPathComponent("gate.sock")
        let gateServer = PreConnectGateServer(socketURL: gateSocketURL, coordinator: coord)
        try gateServer.start()
        defer { gateServer.stop() }
        #expect(PreConnectGateClient.isGateListening(socketPath: gateSocketURL.path))

        // Spawn a real gate client waiting over gate.sock off Swift's cooperative pool
        let clientTask = Task {
            await runOffCooperativePool {
                PreConnectGateClient.requestApproval(
                    socketPath: gateSocketURL.path,
                    sshArgs: ["git@github.com", "git-receive-pack 'coralstay/demo.git'"]
                )
            }
        }

        // Wait until gate request appears in outbox queue
        var pendingReq: PendingSignRequest?
        for _ in 0 ..< 50 {
            let snap = await coord.snapshot()
            if let first = snap.pending.first {
                pendingReq = first
                break
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        let req = try #require(pendingReq)
        #expect(req.requestKind == .preConnectGate)
        #expect(req.peer.pid == getpid())

        // While toggle is OFF, approve must fail with .sessionLocked
        let lockedRes = await coord.approve(requestID: req.id)
        if case .failure(.sessionLocked) = lockedRes {
            // expected
        } else {
            Issue.record("Expected .failure(.sessionLocked), got \(lockedRes)")
        }

        // Turn toggle ON and approve -> gate client receives .approved immediately
        _ = try await coord.unlockToggle()
        let okRes = await coord.approve(requestID: req.id)
        if case .success = okRes {
            // expected
        } else {
            Issue.record("Expected .success, got \(okRes)")
        }

        let gateReply = await clientTask.value
        #expect(gateReply?.decision == .approved)

        // Next, same PID (simulating execv("/usr/bin/ssh")) sends SSH_AGENTC_SIGN_REQUEST -> consumes single-use grant!
        let selfPeer = PeerProcessInfo(pid: getpid(), executableName: "ssh", executablePath: "/usr/bin/ssh")
        let signResp = await coord.enqueueSignRequest(
            keyBlob: signer.metadata.publicKeyBlob,
            payload: Data("userauth-challenge-1".utf8),
            peer: selfPeer
        )
        if case let .signResponse(sigBlob) = signResp {
            #expect(!sigBlob.isEmpty)
        } else {
            Issue.record("Expected immediate signResponse from single-use gate grant, got \(signResp)")
        }

        let persistedApproved = try #require(try store.fetchRecord(id: req.id))
        #expect(persistedApproved.status == .approved)

        // Second sign request from same PID must NOT reuse the consumed grant; it must enqueue normally
        let secondReqID = UUID()
        let secondSignTask = Task {
            await coord.enqueueSignRequest(
                requestID: secondReqID,
                keyBlob: signer.metadata.publicKeyBlob,
                payload: Data("userauth-challenge-2".utf8),
                peer: selfPeer
            )
        }
        try await Task.sleep(nanoseconds: 30_000_000)
        let snapAfterSecond = await coord.snapshot()
        #expect(snapAfterSecond.pending.contains(where: { $0.id == secondReqID }))
        await coord.reject(requestID: secondReqID)
        let secondResp = await secondSignTask.value
        #expect(secondResp == .failure)

        // Fail-Closed: approving a gate request then locking before ssh signs revokes the unconsumed grant
        let revokeGateID = UUID()
        let revokeTask = Task {
            await coord.enqueuePreConnectGate(
                requestID: revokeGateID,
                hostSummary: "git@github.com",
                remoteCommand: "git-receive-pack 'coralstay/revoke.git'",
                peer: selfPeer
            )
        }
        try await Task.sleep(nanoseconds: 30_000_000)
        let approveRevoke = await coord.approve(requestID: revokeGateID)
        if case .success = approveRevoke {
            // expected
        } else {
            Issue.record("Expected .success on revoke gate approve, got \(approveRevoke)")
        }
        _ = await revokeTask.value
        await coord.lockNow()
        let revokedRec = try #require(try store.fetchRecord(id: revokeGateID))
        #expect(revokedRec.status == .failed)

        // Rejection over real gate.sock returns .rejected
        let rejectClientTask = Task {
            await runOffCooperativePool {
                PreConnectGateClient.requestApproval(
                    socketPath: gateSocketURL.path,
                    sshArgs: ["git@github.com", "git-receive-pack 'coralstay/reject.git'"]
                )
            }
        }
        var rejectReqID: UUID?
        for _ in 0 ..< 50 {
            let snap = await coord.snapshot()
            if let first = snap.pending.first {
                rejectReqID = first.id
                break
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        let targetRejectID = try #require(rejectReqID)
        await coord.reject(requestID: targetRejectID)
        let rejectReply = await rejectClientTask.value
        #expect(rejectReply?.decision == .rejected)
    }

    @Test("refreshPending recomputes live 1-depth blast radius, updates commit reason, and prunes dead peers")
    func refreshPendingUpdatesBlastRadiusReasonAndPrunesDeadPeers() async throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-refresh-test-\(UUID().uuidString)", isDirectory: true)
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
        try git(["remote", "add", "origin", "git@github.com:coralstay/refresh-demo.git"])

        try FileManager.default.createDirectory(at: tmp.appendingPathComponent("app"), withIntermediateDirectories: true)
        try """
        def calcTax(amount):
            return amount * 0.10
        """.write(to: tmp.appendingPathComponent("app/calc.py"), atomically: true, encoding: .utf8)
        try git(["add", "."])
        try git(["commit", "-m", "init: initial calcTax"])

        // Create a second commit modifying calcTax (so HEAD has 1 modified file, 0 referencers initially)
        try """
        def calcTax(amount):
            return amount * 0.12
        """.write(to: tmp.appendingPathComponent("app/calc.py"), atomically: true, encoding: .utf8)
        try git(["add", "app/calc.py"])
        try git(["commit", "-m", "feat: first tax tweak"])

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

        let liveID = UUID()
        let livePeer = PeerProcessInfo(
            pid: getpid(),
            executableName: "enclave-ssh-queue",
            executablePath: "/usr/local/bin/enclave-ssh-queue",
            sessionContext: PeerSessionContext(
                callerKind: "사람 터미널",
                sessionID: "tty:ttys001",
                terminalWindow: "iTerm2",
                workingDirectory: tmp.path,
                commandSummary: "git push origin main",
                reasonSummary: "최신 커밋: feat: first tax tweak"
            )
        )
        let liveTask = Task {
            await coord.enqueuePreConnectGate(
                requestID: liveID,
                hostSummary: "git@github.com",
                remoteCommand: "git-receive-pack 'coralstay/refresh-demo.git'",
                peer: livePeer
            )
        }

        // Pick a guaranteed non-existent PID for dead-peer pruning check
        var deadPID: Int32 = 999_991
        while kill(deadPID, 0) == 0 || errno != ESRCH {
            deadPID += 1
        }
        let deadID = UUID()
        let deadPeer = PeerProcessInfo(
            pid: deadPID,
            executableName: "enclave-ssh-queue",
            executablePath: "/usr/local/bin/enclave-ssh-queue",
            sessionContext: PeerSessionContext(workingDirectory: tmp.path, commandSummary: "git push origin main")
        )
        let deadTask = Task {
            await coord.enqueuePreConnectGate(
                requestID: deadID,
                hostSummary: "git@github.com",
                remoteCommand: "git-receive-pack 'coralstay/dead.git'",
                peer: deadPeer
            )
        }

        try await Task.sleep(nanoseconds: 80_000_000)
        let beforeSnap = await coord.snapshot()
        #expect(beforeSnap.pending.count == 2)

        // While waiting in outbox, add a NEW 1-depth caller file referencing calcTax() and amend commit!
        try """
        from app.calc import calcTax

        def buildInvoice():
            return calcTax(500)
        """.write(to: tmp.appendingPathComponent("app/invoice.py"), atomically: true, encoding: .utf8)
        try git(["add", "app/invoice.py"])
        try git(["commit", "--amend", "-m", "feat: tax tweak plus invoice caller"])

        let refreshResult = await coord.refreshPending(requestID: nil, checkPeerLiveness: true)
        #expect(refreshResult.prunedCount == 1)
        #expect(refreshResult.refreshedCount == 1)

        let afterSnap = await coord.snapshot()
        #expect(afterSnap.pending.count == 1)
        let refreshed = try #require(afterSnap.pending.first)
        #expect(refreshed.id == liveID)
        #expect(refreshed.blastRadius.referencingFiles.contains("app/invoice.py"))
        #expect(refreshed.reasonSummary.contains("tax tweak plus invoice caller"))
        #expect(refreshed.contextLinkURL == "https://github.com/coralstay/refresh-demo/tree/main")

        // Verify persistence in outbox.db: compact summary + deterministic Git reason kept, raw JSON blob redacted
        let dbLive = try #require(try store.fetchRecord(id: liveID))
        #expect(dbLive.blastRadiusJSON.isEmpty)
        #expect(dbLive.blastRadiusSummary.contains("1-depth 참조"))
        #expect(dbLive.reasonSummary.contains("tax tweak plus invoice caller"))
        #expect(dbLive.reasonSummary.contains("수정 "))
        let dbDead = try #require(try store.fetchRecord(id: deadID))
        #expect(dbDead.status == .disconnected)

        // Cleanup tasks
        await coord.reject(requestID: liveID)
        _ = await liveTask.value
        _ = await deadTask.value
    }

    @Test("Pending commit subject, read-only fetch filter, diff line deltas, and impact disclosure header")
    func testPendingCommitSubjectReadOnlyFetchAndLineDeltas() async throws {
        #expect(PeerProcessInspector.isReadOnlyRemoteGitCommand("git fetch --update-head-ok origin main"))
        #expect(PeerProcessInspector.isReadOnlyRemoteGitCommand("git pull --ff-only"))
        #expect(PeerProcessInspector.isReadOnlyRemoteGitCommand("git ls-remote origin"))
        #expect(!PeerProcessInspector.isReadOnlyRemoteGitCommand("git push origin main"))
        #expect(!PeerProcessInspector.isReadOnlyRemoteGitCommand("git commit -S -m \"feat: update\""))

        let sampleImpact = BlastRadiusFileImpact(
            modifiedFile: "billing/tax.py",
            changeKind: .modified,
            addedLines: 3,
            deletedLines: 1,
            modifiedSymbols: ["calculate_vat"],
            referencedBy: ["checkout/order_service.py"]
        )
        let sampleReport = BlastRadiusReport(
            repoRoot: "/tmp/demo",
            scopeLabel: "커밋 스테이지",
            modifiedFiles: ["billing/tax.py"],
            modifiedSymbols: ["calculate_vat"],
            referencingFiles: ["checkout/order_service.py"],
            impacts: [sampleImpact],
            analysisTier: .ast
        )
        #expect(sampleImpact.lineDeltaBadge == "+3/-1")
        #expect(sampleReport.totalAddedLines == 3)
        #expect(sampleReport.totalDeletedLines == 1)
        #expect(sampleReport.lineChangeSummary == "+3/-1")
        #expect(sampleReport.disclosureHeaderLine == "영향 범위 · [커밋 스테이지] 수정 1 (+3/-1) · 연관 1")
        #expect(!sampleReport.disclosureHeaderLine.contains("[AST]"))

        // Pending commit message from `-m "..."` must override stale previous HEAD reflog subject
        let commitReason = PeerProcessInspector.buildReasonSummary(
            gitRepo: "enclave-playground",
            gitBranch: "main",
            gitCommit: "chore: old baseline commit",
            commandSummary: "git commit -S -m \"feat: [세율변경] (1/1) 부가세율 12% 조정\"",
            blastRadius: sampleReport
        )
        #expect(commitReason.contains("feat: [세율변경] (1/1) 부가세율 12% 조정"))
        #expect(!commitReason.contains("chore: old baseline commit"))
        #expect(commitReason.contains("수정 1개"))

        // Read-only git fetch must display remote sync label and suppress stale HEAD impact scope
        let fetchReason = PeerProcessInspector.buildReasonSummary(
            gitRepo: "github-governance",
            gitBranch: "main",
            gitCommit: "chore: unrelated old commit",
            commandSummary: "git fetch --update-head-ok origin main",
            blastRadius: sampleReport
        )
        #expect(fetchReason.contains("원격 동기화"))
        #expect(fetchReason.contains("git fetch --update-head-ok origin main"))
        #expect(!fetchReason.contains("unrelated old commit"))
        #expect(!fetchReason.contains("수정 1개"))

        // End-to-end staged diff line count + read-only fetch skipping stale HEAD blast radius
        let temporaryRepository = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-delta-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: temporaryRepository, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: temporaryRepository) }

        func runGit(_ arguments: [String]) throws {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            process.arguments = arguments
            process.currentDirectoryURL = temporaryRepository
            process.standardOutput = Pipe()
            process.standardError = Pipe()
            try process.run()
            process.waitUntilExit()
            #expect(process.terminationStatus == 0)
        }

        try runGit(["init", "-b", "main"])
        try runGit(["config", "user.name", "Tester"])
        try runGit(["config", "user.email", "tester@example.com"])
        try runGit(["config", "commit.gpgsign", "false"])
        try "def compute_tax(amount):\n    return amount * 0.10\n".write(
            to: temporaryRepository.appendingPathComponent("tax.py"),
            atomically: true,
            encoding: .utf8
        )
        try runGit(["add", "tax.py"])
        try runGit(["commit", "-m", "chore: initial"])

        try "def compute_tax(amount):\n    rate = 0.12\n    return amount * rate\n".write(
            to: temporaryRepository.appendingPathComponent("tax.py"),
            atomically: true,
            encoding: .utf8
        )
        try runGit(["add", "tax.py"])

        let stagedReport = BlastRadiusAnalyzer.analyze(
            workingDirectory: temporaryRepository.path,
            commandSummary: "git commit -S -m \"feat: adjust rate\"",
            isCommitSigning: true
        )
        let taxImpact = try #require(stagedReport.impacts.first { $0.modifiedFile == "tax.py" })
        #expect(taxImpact.addedLines == 2)
        #expect(taxImpact.deletedLines == 1)
        #expect(taxImpact.lineDeltaBadge == "+2/-1")

        let testClock = TestClock()
        let testSigner = try InMemoryP256Signer(name: "github-auth", approvalPolicy: .toggleClick)
        let testUnlock = UnlockSessionManager(unlocker: FakeBiometricUnlocker(), clock: { testClock.now() })
        let coordinator = ApprovalQueueCoordinator(
            signer: testSigner,
            unlockSession: testUnlock,
            resolveITermTitles: false,
            clock: { testClock.now() }
        )
        let fetchRequestID = UUID()
        let fetchPeer = PeerProcessInfo(
            pid: getpid(),
            executableName: "enclave-ssh-queue",
            executablePath: "/usr/local/bin/enclave-ssh-queue",
            sessionContext: PeerSessionContext(
                workingDirectory: temporaryRepository.path,
                commandSummary: "git fetch origin main"
            )
        )
        let fetchTask = Task {
            await coordinator.enqueuePreConnectGate(
                requestID: fetchRequestID,
                hostSummary: "git@github.com",
                remoteCommand: "git-upload-pack 'coralstay/demo.git'",
                peer: fetchPeer
            )
        }
        try await Task.sleep(nanoseconds: 80_000_000)
        _ = await coordinator.refreshPending(requestID: fetchRequestID, checkPeerLiveness: false)
        let snapshotAfterFetchRefresh = await coordinator.snapshot()
        let pendingFetch = try #require(snapshotAfterFetchRefresh.pending.first { $0.id == fetchRequestID })
        #expect(pendingFetch.blastRadius.isEmpty)
        #expect(pendingFetch.reasonSummary.contains("원격 동기화"))

        await coordinator.reject(requestID: fetchRequestID)
        _ = await fetchTask.value
    }

    @Test("In-place key rename preserves fingerprint, unified default profile names, and gate key selection")
    func testInPlaceKeyRenameAndUnifiedNaming() async throws {
        let defaultProfile = IdentityProfile.defaultProfile()
        #expect(defaultProfile.identities.map(\.name) == [
            "human-auth-github",
            "human-sign-git",
            "ai-sign-antigravity",
            "ai-sign-claude-code",
        ])
        #expect(KeyApprovalPolicy.toggleClick.isHumanPolicy == true)
        #expect(KeyApprovalPolicy.biometryTimed.isHumanPolicy == true)
        #expect(KeyApprovalPolicy.autoSign.isHumanPolicy == false)
        #expect(KeyApprovalPolicy.toggleClick.displayBadge.contains("사람"))
        #expect(KeyApprovalPolicy.autoSign.displayBadge.contains("AI"))

        let tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-rename-test-\(UUID().uuidString)", isDirectory: true)
        let keysDirectory = tempDirectory.appendingPathComponent("keys", isDirectory: true)
        try FileManager.default.createDirectory(at: keysDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDirectory) }

        func seedStoredRecord(name: String, policy: KeyApprovalPolicy) throws -> (UUID, String, Data) {
            let privateKey = P256.Signing.PrivateKey()
            let publicBlob = try OpenSSHECDSA.encodePublicKeyBlob(x963PublicKey: privateKey.publicKey.x963Representation)
            let openSSHLine = OpenSSHECDSA.formatAuthorizedKeyLine(
                publicKeyBlob: publicBlob,
                comment: "\(name)@enclave-ssh-queue"
            )
            let recordID = UUID()
            let record = StoredEnclaveKeyRecord(
                id: recordID,
                name: name,
                approvalPolicy: policy,
                publicKeyBlobBase64: publicBlob.base64EncodedString(),
                publicKeyOpenSSH: openSSHLine,
                enclaveDataRepresentationBase64: Data("opaque-enclave-handle-\(name)".utf8).base64EncodedString(),
                createdAt: Date()
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            let encoded = try encoder.encode(record)
            try SecureEnclaveKeyStore.writePrivateFileAtomically(
                data: encoded,
                to: keysDirectory.appendingPathComponent("\(recordID.uuidString).json")
            )
            return (recordID, OpenSSHECDSA.fingerprintSHA256(publicKeyBlob: publicBlob), publicBlob)
        }

        let (authID, authFingerprint, authBlob) = try seedStoredRecord(name: "github-auth", policy: .toggleClick)
        let (aiID, aiFingerprint, aiBlob) = try seedStoredRecord(name: "ai-antigravity", policy: .autoSign)

        let store = try SecureEnclaveKeyStore(baseDirectory: tempDirectory)
        let renamedAuth = try store.renameKey(nameOrID: "github-auth", to: "human-auth-github")
        #expect(renamedAuth.id == authID)
        #expect(renamedAuth.name == "human-auth-github")
        #expect(renamedAuth.fingerprint == authFingerprint)
        #expect(renamedAuth.publicKeyBlob == authBlob)
        #expect(renamedAuth.publicKeyOpenSSH.hasSuffix(" human-auth-github@enclave-ssh-queue"))

        let renamedAI = try store.renameKey(nameOrID: aiID.uuidString, to: "ai-sign-antigravity")
        #expect(renamedAI.id == aiID)
        #expect(renamedAI.name == "ai-sign-antigravity")
        #expect(renamedAI.fingerprint == aiFingerprint)
        #expect(renamedAI.publicKeyBlob == aiBlob)

        #expect(throws: KeyStoreError.self) {
            _ = try store.renameKey(nameOrID: "human-auth-github", to: "ai-sign-antigravity")
        }
        #expect(throws: KeyStoreError.self) {
            _ = try store.renameKey(nameOrID: "human-auth-github", to: "../bad-name")
        }

        let reloadedStore = try SecureEnclaveKeyStore(baseDirectory: tempDirectory)
        let reloadedNames = Set(reloadedStore.listKeys().map(\.name))
        #expect(reloadedNames == ["human-auth-github", "ai-sign-antigravity"])

        // Pre-connect gate selects human-auth-github even when human-sign-git is registered first
        let multiSigner = try InMemoryP256Signer(specs: [
            (name: "human-sign-git", policy: .toggleClick),
            (name: "human-auth-github", policy: .toggleClick),
            (name: "ai-sign-antigravity", policy: .autoSign),
        ])
        let testClock = TestClock()
        let coordinator = ApprovalQueueCoordinator(
            signer: multiSigner,
            unlockSession: UnlockSessionManager(unlocker: FakeBiometricUnlocker(), clock: { testClock.now() }),
            resolveITermTitles: false,
            clock: { testClock.now() }
        )
        let gateRequestID = UUID()
        let gateTask = Task {
            await coordinator.enqueuePreConnectGate(
                requestID: gateRequestID,
                hostSummary: "git@github.com",
                remoteCommand: "git-receive-pack 'coralstay/demo.git'",
                peer: PeerProcessInfo(pid: getpid(), executableName: "ssh", executablePath: "/usr/bin/ssh")
            )
        }
        try await Task.sleep(nanoseconds: 80_000_000)
        let snapshot = await coordinator.snapshot()
        let pendingGate = try #require(snapshot.pending.first { $0.id == gateRequestID })
        #expect(pendingGate.keyName == "human-auth-github")
        await coordinator.reject(requestID: gateRequestID)
        _ = await gateTask.value
    }
}
