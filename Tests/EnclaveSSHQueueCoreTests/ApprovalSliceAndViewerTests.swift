// ---
// title: ApprovalSliceAndViewerTests
// description: 3~5파일 폭발 반경 압축 정책·[업무이름] (k/N) 태그 파싱·전수 분할 계획·불변 Git Diff 스냅샷·VS Code/iTerm2+Neovim 뷰어 명령 단위 테스트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 5개 파일 상한 압축, [업무이름] (k/N) 커밋 분할 태그, 외 N건 생략 없는 전수 분할 계획, 경로 탈출(..) 차단,
//   작업 트리 변조에 영향받지 않는 불변 Git Diff 스냅샷(TOCTOU 방어), POSIX 셸 이스케이프를 결정론적으로 보장해야 한다.
// [동작] 순수 Swift Testing 스위트로 태그 파싱, 생성물 분리 집계, 12개 파일 3~5파일 분할 전수 보존,
//   실제 임시 Git 저장소의 다중 [업무] (1/2)~(2/2) 커밋 분석과 불변 스냅샷 Diff, 외부 뷰어 명령 생성을 검증한다.
// [확인] make test (swift test)로 실행한다.
// [한계] 실제 VS Code GUI·iTerm2 Apple Events 팝업 렌더링은 로컬 호스트 수동 확인으로 보완한다.

import EnclaveSSHQueueCore
import Foundation
import Testing

@Suite("Approval Slice Compression, Work Tagging & Immutable Diff Viewer")
struct ApprovalSliceAndViewerTests {
    @Test("WorkSliceTag parses [work] (k/N), [work] k/N, and [work] formats cleanly")
    func parseWorkSliceTags() {
        let t1 = ApprovalSlicePolicy.parseWorkSliceTag(from: "feat(governance): [prod-approval-gate] (1/3) 훅 정책 변경")
        #expect(t1 == WorkSliceTag(workName: "prod-approval-gate", stepIndex: 1, stepTotal: 3))
        #expect(t1?.badgeLabel == "[prod-approval-gate] 1/3")

        let t2 = ApprovalSlicePolicy.parseWorkSliceTag(from: "[lock-lab-4axis] 2/4 4축 게이지 추가")
        #expect(t2 == WorkSliceTag(workName: "lock-lab-4axis", stepIndex: 2, stepTotal: 4))
        #expect(t2?.badgeLabel == "[lock-lab-4axis] 2/4")

        let t3 = ApprovalSlicePolicy.parseWorkSliceTag(from: "fix: [결제정산-핫픽스] 멱등키 보정")
        #expect(t3 == WorkSliceTag(workName: "결제정산-핫픽스", stepIndex: nil, stepTotal: nil))
        #expect(t3?.badgeLabel == "[결제정산-핫픽스]")

        #expect(ApprovalSlicePolicy.parseWorkSliceTag(from: "chore: plain commit without tag") == nil)
    }

    @Test("5-file blast radius cap separates generated lockfiles from human budget while preserving 100% of files in split plan")
    func fiveFileCompressionAndZeroTruncationSplitPlan() {
        // 5 human files + 1 generated lockfile -> within 5 human file budget!
        let fivePlusLock = [
            "Sources/Core/A.swift",
            "Sources/Core/B.swift",
            "Sources/Core/C.swift",
            "Sources/CLI/D.swift",
            "Tests/E.swift",
            "frontend/package-lock.json",
        ]
        let okSummary = ApprovalSlicePolicy.evaluate(modifiedFiles: fivePlusLock)
        #expect(okSummary.humanModifiedFiles.count == 5)
        #expect(okSummary.generatedModifiedFiles == ["frontend/package-lock.json"])
        #expect(!okSummary.exceedsBudget)
        #expect(okSummary.budgetGuidance == nil)

        // 12 human files across 3 modules -> exceeds 5-file cap, produces deterministic 3~5 file split with ZERO omitted files!
        let twelveFiles = [
            "backend/api/A.java",
            "backend/api/B.java",
            "backend/api/C.java",
            "backend/api/D.java",
            "backend/api/E.java",
            "backend/api/F.java",
            "frontend/src/Page.tsx",
            "frontend/src/View.tsx",
            "frontend/src/Test.tsx",
            "scripts/check.py",
            "scripts/test_check.py",
            "README.md",
            "frontend/package-lock.json",
        ]
        let bigSummary = ApprovalSlicePolicy.evaluate(
            modifiedFiles: twelveFiles,
            explicitWorkName: "결제정산-리팩터"
        )
        #expect(bigSummary.exceedsBudget)
        #expect(bigSummary.budgetGuidance?.contains("[결제정산-리팩터]") == true)
        #expect(bigSummary.suggestedSplits.count >= 3)

        // Verify 100% file preservation (zero dropped files, every bucket <= 5 human files, sequential 1/N..N/N)
        let flattened = bigSummary.suggestedSplits.flatMap(\.files)
        #expect(Set(flattened) == Set(twelveFiles))
        #expect(flattened.count == twelveFiles.count)
        for (idx, bucket) in bigSummary.suggestedSplits.enumerated() {
            #expect(bucket.stepIndex == idx + 1)
            #expect(bucket.stepTotal == bigSummary.suggestedSplits.count)
            #expect(bucket.workName == "결제정산-리팩터")
            let humanInBucket = bucket.files.filter { !ApprovalSlicePolicy.isGeneratedPath($0) }.count
            #expect(humanInBucket <= 5)
        }
    }

    @Test("Multi-commit [work] (1/2)+(2/2) stack stays within 5-file per-commit budget and extracts immutable TOCTOU-safe Diff snapshots")
    func multiCommitWorkStackAndImmutableDiffSnapshots() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-slice-diff-\(UUID().uuidString)", isDirectory: true)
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

        func writeFile(_ rel: String, _ content: String) throws {
            let url = tmp.appendingPathComponent(rel)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try content.write(to: url, atomically: true, encoding: .utf8)
        }

        try git(["init", "-b", "main"])
        try git(["config", "user.name", "Test User"])
        try git(["config", "user.email", "test@example.com"])
        try writeFile("src/ledger.py", "def post_voucher(v):\n    return v\n")
        try writeFile("src/caller.py", "from ledger import post_voucher\nprint(post_voucher(1))\n")
        try git(["add", "."])
        try git(["commit", "-m", "chore: initial"])
        try git(["update-ref", "refs/remotes/origin/main", "HEAD"])

        // Slice 1/2 (3 files)
        try writeFile("src/ledger.py", "def post_voucher(v):\n    return v * 2\n")
        try writeFile("src/guard_a.py", "A = 1\n")
        try writeFile("src/guard_b.py", "B = 2\n")
        try git(["add", "."])
        try git(["commit", "-m", "feat: [정산-분할승인] (1/2) 원장 계산 및 가드"])

        // Slice 2/2 (3 files -> aggregate 6 files > 5, but each tagged commit is <= 5!)
        try writeFile("src/guard_c.py", "C = 3\n")
        try writeFile("src/guard_d.py", "D = 4\n")
        try writeFile("src/guard_e.py", "E = 5\n")
        try git(["add", "."])
        try git(["commit", "-m", "feat: [정산-분할승인] (2/2) 후속 가드 보강"])

        // Mutate working tree AFTER commit to prove TOCTOU defense (Diff snapshot must still show committed `v * 2`, NOT `9999`!)
        try writeFile("src/ledger.py", "def post_voucher(v):\n    return 9999  # tampered working tree\n")

        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .unpushed)
        #expect(report.baseRef == "origin/main")
        #expect(report.headRef == "HEAD")
        #expect(report.workTagBadge == "[정산-분할승인] 1/2")
        #expect(report.workSlice.commits.count == 2)
        #expect(!report.workSlice.exceedsBudget)
        #expect(!report.isLargeChange())
        #expect(report.referencingFiles.contains("src/caller.py"))

        // Verify immutable Diff preview ignores tampered working tree
        let preview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "src/ledger.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: false
        )
        #expect(preview.errorMessage == nil)
        #expect(preview.addedLines == 1)
        #expect(preview.deletedLines == 1)
        #expect(preview.diffText.contains("return v * 2"))
        #expect(!preview.diffText.contains("9999"))

        // Verify immutable 0400 snapshot files on disk
        let snaps = try DiffViewerLauncher.prepareImmutableSnapshots(
            repoRoot: report.repoRoot,
            relativePath: "src/ledger.py",
            baseRef: report.baseRef,
            headRef: report.headRef
        )
        defer { try? FileManager.default.removeItem(at: snaps.snapshotDir) }
        #expect((try String(contentsOf: snaps.beforeURL, encoding: .utf8)).contains("return v"))
        #expect((try String(contentsOf: snaps.afterURL, encoding: .utf8)).contains("return v * 2"))
        #expect(!(try String(contentsOf: snaps.afterURL, encoding: .utf8)).contains("9999"))

        // Verify 1-depth reference preview locates matched symbol line
        let refPreview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "src/caller.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: true,
            matchedSymbols: ["post_voucher()"]
        )
        #expect(refPreview.matchedLineNumbers.contains(1))
        #expect(refPreview.matchedLineNumbers.contains(2))
    }

    @Test("DiffViewerLauncher blocks path traversal and safely escapes VS Code and iTerm2+Neovim commands")
    func viewerPathTraversalAndExternalCommands() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-viewer-sec-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        #expect(throws: DiffViewerError.self) {
            _ = try DiffViewerLauncher.validateRelativePath("../etc/passwd", inside: tmp.path)
        }
        #expect(throws: DiffViewerError.self) {
            _ = try DiffViewerLauncher.validateRelativePath("/etc/passwd", inside: tmp.path)
        }

        let beforeURL = URL(fileURLWithPath: "/tmp/before file's $name.swift")
        let afterURL = URL(fileURLWithPath: "/tmp/after file's $name.swift")

        let vscodeCmd = try DiffViewerLauncher.buildExternalCommand(
            mode: .vscode,
            beforeURL: beforeURL,
            afterURL: afterURL,
            toolResolver: { $0 == "code" ? "/usr/local/bin/code" : nil }
        )
        #expect(vscodeCmd.executablePath == "/usr/local/bin/code")
        #expect(vscodeCmd.arguments == ["--reuse-window", "--diff", beforeURL.path, afterURL.path])

        let nvimCmd = try DiffViewerLauncher.buildExternalCommand(
            mode: .itermNvim,
            beforeURL: beforeURL,
            afterURL: afterURL,
            toolResolver: { $0 == "nvim" ? "/opt/homebrew/bin/nvim" : nil }
        )
        #expect(nvimCmd.executablePath == "/usr/bin/osascript")
        #expect(nvimCmd.arguments.first == "-e")
        let script = nvimCmd.arguments.last ?? ""
        #expect(script.contains("tell application \"iTerm2\""))
        #expect(script.contains("-d -R"))
        // POSIX single-quote escape (`'\''`) is further AppleScript-escaped (`'\\''`)
        #expect(script.contains("'\\\\''"))
        #expect(script.contains("$name.swift'"))

        // Missing tool fails cleanly with toolNotFound
        #expect(throws: DiffViewerError.toolNotFound("code (Visual Studio Code CLI)")) {
            _ = try DiffViewerLauncher.buildExternalCommand(
                mode: .vscode,
                beforeURL: beforeURL,
                afterURL: afterURL,
                toolResolver: { _ in nil }
            )
        }
    }
}
