// ---
// title: ApprovalSliceAndViewerTests
// description: 3~5파일 압축·우회차단·균등분할·한글/삭제/이름변경/머지/바이너리/TOCTOU/보안/동시성 전수 검증 스위트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 승인 게이트의 3~5파일 상한 우회, 경로/심볼릭링크 탈출, Git 옵션/외부 diff 주입, /usr/bin/open 활성 파일 실행,
//   TOCTOU 작업 트리 변조, 한글/삭제/이름변경/머지/바이너리/대형 Diff/20-way 동시 스냅샷 경계를 빠짐없이 검증해야 한다.
// [동작] 순수 정책 단위 테스트와 임시 Git 저장소 실측 테스트 13건으로 핵심 불변식을 결정론적으로 검증한다.
// [확인] make test 실행 시 13개 테스트 전수 통과로 검증한다.
// [한계] 실제 Visual Studio Code·iTerm2 GUI 창 팝업은 호스트 macOS 수동/스모크 확인 영역이며 본 스위트는 명령·스냅샷 계약을 검증한다.

import Darwin
import EnclaveSSHQueueCore
import Foundation
import Testing

@Suite("Approval Slice Compression, Work Tagging, Security & Immutable Diff Viewer")
struct ApprovalSliceAndViewerTests {
    private func runGit(_ repo: URL, _ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        p.arguments = ["-C", repo.path, "-c", "commit.gpgsign=false"] + args
        let errPipe = Pipe()
        p.standardOutput = FileHandle.nullDevice
        p.standardError = errPipe
        try p.run()
        p.waitUntilExit()
        if p.terminationStatus != 0 {
            let msg = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            Issue.record("git \(args.joined(separator: " ")) failed: \(msg)")
        }
        #expect(p.terminationStatus == 0)
    }

    private func writeFile(_ root: URL, _ rel: String, _ content: String) throws {
        let dst = root.appendingPathComponent(rel)
        try FileManager.default.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        try content.write(to: dst, atomically: true, encoding: .utf8)
    }

    private func makeTempRepo(_ prefix: String) throws -> URL {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        try runGit(tmp, ["init", "-b", "main"])
        try runGit(tmp, ["config", "user.name", "Tester"])
        try runGit(tmp, ["config", "user.email", "tester@example.com"])
        return tmp
    }

    private func posixMode(_ url: URL) throws -> mode_t {
        var st = stat()
        #expect(lstat(url.path, &st) == 0)
        return st.st_mode & 0o777
    }

    // MARK: 1. WorkSliceTag Parsing (Happy + Adversarial Boundaries)

    @Test("WorkSliceTag parses valid tags, prefers slice bracket, and rejects array[0]/nested/broken/truncated syntax")
    func parseWorkSliceTags() {
        let t1 = ApprovalSlicePolicy.parseWorkSliceTag(from: "feat(settle): [정산-락실험] (2/3) 4축 실험 API 추가")
        #expect(t1 == WorkSliceTag(workName: "정산-락실험", stepIndex: 2, stepTotal: 3))
        #expect(t1?.badgeLabel == "[정산-락실험] 2/3")

        let t2 = ApprovalSlicePolicy.parseWorkSliceTag(from: "[prod-approval-gate] 1/2 Add workflow guard")
        #expect(t2 == WorkSliceTag(workName: "prod-approval-gate", stepIndex: 1, stepTotal: 2))

        let t3 = ApprovalSlicePolicy.parseWorkSliceTag(from: "[hotfix-timeout] fix socket poll")
        #expect(t3 == WorkSliceTag(workName: "hotfix-timeout", stepIndex: nil, stepTotal: nil))
        #expect(t3?.badgeLabel == "[hotfix-timeout]")

        // Multi-bracket: prefers bracket with valid (k/N) over leading [feat] or whitespace [   ]
        let t4 = ApprovalSlicePolicy.parseWorkSliceTag(from: "[feat] [prod-gate] (1/3) 훅 변경")
        #expect(t4 == WorkSliceTag(workName: "prod-gate", stepIndex: 1, stepTotal: 3))

        let t5 = ApprovalSlicePolicy.parseWorkSliceTag(from: "[   ] [real-work] (1/2) fix")
        #expect(t5 == WorkSliceTag(workName: "real-work", stepIndex: 1, stepTotal: 2))

        // Code subscripts and nested brackets MUST NOT produce fake work tags!
        #expect(ApprovalSlicePolicy.parseWorkSliceTag(from: "fix: handle array[0] and dict[str]") == nil)
        #expect(ApprovalSlicePolicy.parseWorkSliceTag(from: "[[nested]] (1/2) desc") == nil)
        #expect(ApprovalSlicePolicy.parseWorkSliceTag(from: "[] (1/2) empty") == nil)
        #expect(ApprovalSlicePolicy.parseWorkSliceTag(from: "chore: normal commit without work tag") == nil)

        // Invalid step bounds / unbalanced parens / truncated denominators keep tag name without bogus step numbers
        for badStep in ["[work] (3/2) over", "[work] (0/2) zero", "[work] (1/0) div0", "[work] (1/2 unclosed", "[work] 1/2) unopened", "[work] 1/1000 trunc", "[work] 1/2/3 ver"] {
            let parsed = ApprovalSlicePolicy.parseWorkSliceTag(from: badStep)
            #expect(parsed?.workName == "work")
            #expect(parsed?.stepIndex == nil)
            #expect(parsed?.stepTotal == nil)
        }
    }

    // MARK: 2. Balanced 3~5 File Splitting, Tiny Cluster Packing & Generated-Only Non-Failure

    @Test("Balanced 3-5 file split produces 3+3/4+3/4+4+3, packs interleaved tiny dirs, caps generated slices, and never flags generated-only commits")
    func fiveFileCompressionAndZeroTruncationSplitPlan() {
        // Balanced per-cluster splitting: 6 -> 3+3, 7 -> 4+3, 11 -> 4+4+3
        let sixFiles = (1...6).map { "Sources/Core/File\($0).swift" }
        let split6 = ApprovalSlicePolicy.suggestSplitPlan(modifiedFiles: sixFiles, workName: "six", maxFilesPerSlice: 5)
        #expect(split6.map(\.files.count) == [3, 3])
        #expect(Set(split6.flatMap(\.files)) == Set(sixFiles))

        let sevenFiles = (1...7).map { "Sources/Core/File\($0).swift" }
        let split7 = ApprovalSlicePolicy.suggestSplitPlan(modifiedFiles: sevenFiles, workName: "seven", maxFilesPerSlice: 5)
        #expect(split7.map(\.files.count) == [4, 3])

        let elevenFiles = (1...11).map { String(format: "Sources/Core/File%02d.swift", $0) }
        let split11 = ApprovalSlicePolicy.suggestSplitPlan(modifiedFiles: elevenFiles, workName: "eleven", maxFilesPerSlice: 5)
        #expect(split11.map(\.files.count) == [4, 4, 3])

        // Interleaved tiny 1-file directories pack together into 3-file bucket (zero stranded 1-file buckets!)
        let interleaved = ["a/x.swift"]
            + (1...5).map { "b/f\($0).swift" }
            + ["c/x.swift"]
            + (1...5).map { "d/f\($0).swift" }
            + ["e/x.swift"]
        let splitInter = ApprovalSlicePolicy.suggestSplitPlan(modifiedFiles: interleaved, workName: "inter", maxFilesPerSlice: 5)
        #expect(splitInter.count == 3)
        #expect(splitInter.map(\.files.count).sorted() == [3, 5, 5])
        #expect(Set(splitInter.flatMap(\.files)) == Set(interleaved))

        // Generated-only commit (6 non-executable lockfiles/raw json, 0 human files) MUST NOT flag large_change!
        let genOnly = [
            "frontend/package-lock.json",
            "docs/reports/raw/r1.json",
            "docs/reports/raw/r2.json",
            "docs/reports/raw/r3.json",
            "docs/reports/raw/r4.json",
            "docs/reports/raw/r5.json",
        ]
        let genSummary = ApprovalSlicePolicy.evaluate(modifiedFiles: genOnly, maxModifiedFiles: 5)
        #expect(genSummary.humanModifiedFiles.isEmpty)
        #expect(genSummary.generatedModifiedFiles.count == 6)
        #expect(genSummary.exceedsBudget == false)
        let genReport = BlastRadiusReport(modifiedFiles: genOnly, workSlice: genSummary)
        #expect(genReport.isLargeChange() == false)

        // Mixed 1 human + 25 generated files caps generated slices at <=10 per slice with 100% file conservation
        let mixedGen = ["docs/README.md"] + (1...25).map { String(format: "docs/reports/raw/run_%02d.json", $0) }
        let splitMixed = ApprovalSlicePolicy.suggestSplitPlan(modifiedFiles: mixedGen, workName: "reports", maxFilesPerSlice: 5)
        #expect(Set(splitMixed.flatMap(\.files)) == Set(mixedGen))
        #expect(splitMixed.flatMap(\.files).count == mixedGen.count)
        for bucket in splitMixed {
            #expect(bucket.files.count <= ApprovalSlicePolicy.maxGeneratedFilesPerSlice)
        }
    }

    // MARK: 3. Approval Budget Bypass Vectors Blocked

    @Test("Budget bypasses via executable /generated/ code, mixed work tags, or excessive multi-commit pushes are blocked")
    func budgetBypassVectorsBlocked() {
        // 1. Executable code under /generated/ or *.generated.swift or unanchored docs/reports/raw MUST count as human files!
        let execGeneratedDir = ["README.md"] + (1...6).map { "Sources/Core/generated/Backdoor\($0).swift" }
        let evalDir = ApprovalSlicePolicy.evaluate(modifiedFiles: execGeneratedDir, maxModifiedFiles: 5)
        #expect(evalDir.humanModifiedFiles.count == 7)
        #expect(evalDir.generatedModifiedFiles.isEmpty)
        #expect(evalDir.exceedsBudget == true)

        let execGeneratedSuffix = ["README.md"] + (1...6).map { "Sources/Core/Bypass\($0).generated.swift" }
        let evalSuffix = ApprovalSlicePolicy.evaluate(modifiedFiles: execGeneratedSuffix, maxModifiedFiles: 5)
        #expect(evalSuffix.humanModifiedFiles.count == 7)
        #expect(evalSuffix.exceedsBudget == true)

        let unanchoredRawSwift = ["README.md"] + (1...6).map { "Sources/docs/reports/raw/Exploit\($0).swift" }
        let evalRawSwift = ApprovalSlicePolicy.evaluate(modifiedFiles: unanchoredRawSwift, maxModifiedFiles: 5)
        #expect(evalRawSwift.humanModifiedFiles.count == 7)
        #expect(evalRawSwift.exceedsBudget == true)

        let anchoredRawSwift = ["docs/reports/raw/Exploit.swift"]
        #expect(ApprovalSlicePolicy.isGeneratedPath(anchoredRawSwift[0]) == false)

        // 2. Mixed work names in one push MUST flag exceedsBudget and surface both names
        let mixedCommits = [
            SliceCommitInfo(shortSHA: "1111111", subject: "[auth-fix] (1/2) a", workTag: WorkSliceTag(workName: "auth-fix", stepIndex: 1, stepTotal: 2), files: ["a1.swift", "a2.swift", "a3.swift", "a4.swift"], humanFileCount: 4, generatedFileCount: 0, exceedsBudget: false),
            SliceCommitInfo(shortSHA: "2222222", subject: "[billing-fix] (1/2) b", workTag: WorkSliceTag(workName: "billing-fix", stepIndex: 1, stepTotal: 2), files: ["b1.swift", "b2.swift", "b3.swift", "b4.swift"], humanFileCount: 4, generatedFileCount: 0, exceedsBudget: false),
        ]
        let evalMixed = ApprovalSlicePolicy.evaluate(
            modifiedFiles: mixedCommits.flatMap(\.files),
            commits: mixedCommits,
            maxModifiedFiles: 5
        )
        #expect(evalMixed.hasMixedWorkNames == true)
        #expect(evalMixed.distinctWorkNames == ["auth-fix", "billing-fix"])
        #expect(evalMixed.aggregatedBadgeLabel == "[auth-fix +1]")
        #expect(evalMixed.exceedsBudget == true)

        // 3. Excessive multi-commit push (6 commits x 5 files = 30 human files > limit*4 = 20) MUST trigger exceedsBudget
        var manyCommits: [SliceCommitInfo] = []
        var allManyFiles: [String] = []
        for idx in 1...6 {
            let fs = (1...5).map { "src/m\(idx)_f\($0).swift" }
            allManyFiles.append(contentsOf: fs)
            manyCommits.append(SliceCommitInfo(
                shortSHA: String(format: "%07x", idx),
                subject: "[mega] (\(idx)/6) part",
                workTag: WorkSliceTag(workName: "mega", stepIndex: idx, stepTotal: 6),
                files: fs,
                humanFileCount: 5,
                generatedFileCount: 0,
                exceedsBudget: false
            ))
        }
        let evalMany = ApprovalSlicePolicy.evaluate(modifiedFiles: allManyFiles, commits: manyCommits, maxModifiedFiles: 5)
        #expect(evalMany.exceedsBudget == true)
    }

    // MARK: 4. Multi-Commit [work] (1/2)+(2/2) Stack, Pinned 40-char SHAs & Immutable Snapshots

    @Test("Multi-commit [work] (1/2)+(2/2) stack shows 1~2/2 badge, pins 40-char SHAs, and extracts TOCTOU-safe Diff snapshots")
    func multiCommitWorkStackAndImmutableDiffSnapshots() throws {
        let tmp = try makeTempRepo("enclave-slice-git")
        defer { try? FileManager.default.removeItem(at: tmp) }

        try writeFile(tmp, "src/ledger.py", "def post_voucher(v):\n    return v + 1\n")
        try writeFile(tmp, "src/caller.py", "from ledger import post_voucher\nres = post_voucher(10)\n")
        try writeFile(tmp, "src/a.py", "A = 1\n")
        try writeFile(tmp, "src/b.py", "B = 1\n")
        try writeFile(tmp, "src/c.py", "C = 1\n")
        try writeFile(tmp, "src/d.py", "D = 1\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "chore: initial baseline"])
        try runGit(tmp, ["update-ref", "refs/remotes/origin/main", "HEAD"])

        try writeFile(tmp, "src/ledger.py", "def post_voucher(v):\n    return v + 2\n")
        try writeFile(tmp, "src/a.py", "A = 2\n")
        try writeFile(tmp, "src/b.py", "B = 2\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "feat: [정산-분할승인] (1/2) 원장 코어 3파일 변경"])

        try writeFile(tmp, "src/c.py", "C = 2\n")
        try writeFile(tmp, "src/d.py", "D = 2\n")
        try writeFile(tmp, "frontend/package-lock.json", "{\"lockfileVersion\": 3}\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "feat: [정산-분할승인] (2/2) 보조 2파일 및 락파일"])

        // Tamper working tree AFTER commit (including blanking caller.py!) to prove full TOCTOU immunity!
        try writeFile(tmp, "src/ledger.py", "def post_voucher(v):\n    return 999999  # TAMPERED\n")
        try writeFile(tmp, "src/caller.py", "# TAMPERED BLANK CALLER\n")

        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .unpushed)
        #expect(report.baseRef.count == 40)
        #expect(report.headRef.count == 40)
        #expect(report.workTagBadge == "[정산-분할승인] 1~2/2")
        #expect(report.workSlice.commits.count == 2)
        #expect(report.workSlice.commits[0].humanFileCount == 3)
        #expect(report.workSlice.commits[1].humanFileCount == 2)
        #expect(report.workSlice.commits[1].generatedFileCount == 1)
        #expect(report.workSlice.exceedsBudget == false)
        #expect(report.isLargeChange() == false)
        // Caller detection MUST still find src/caller.py from committed HEAD despite working-tree blanking!
        #expect(report.referencingFiles.contains("src/caller.py"))

        let preview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "src/ledger.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: false
        )
        #expect(preview.errorMessage == nil)
        #expect(preview.contentKind == .unifiedDiff)
        #expect(preview.diffText.contains("return v + 2"))
        #expect(!preview.diffText.contains("999999"))
        #expect(preview.addedLines == 1)
        #expect(preview.deletedLines == 1)
        #expect(!preview.parsedLines.isEmpty)

        let snaps = try DiffViewerLauncher.prepareImmutableSnapshots(
            repoRoot: report.repoRoot,
            relativePath: "src/ledger.py",
            baseRef: report.baseRef,
            headRef: report.headRef
        )
        defer {
            _ = chmod(snaps.snapshotDir.path, 0o700)
            _ = chmod(snaps.beforeURL.path, 0o600)
            _ = chmod(snaps.afterURL.path, 0o600)
            try? FileManager.default.removeItem(at: snaps.snapshotDir)
        }
        #expect(try posixMode(snaps.snapshotDir) == 0o500)
        #expect(try posixMode(snaps.beforeURL) == 0o400)
        #expect(try posixMode(snaps.afterURL) == 0o400)
        #expect(try String(contentsOf: snaps.beforeURL, encoding: .utf8).contains("return v + 1"))
        let afterContent = try String(contentsOf: snaps.afterURL, encoding: .utf8)
        #expect(afterContent.contains("return v + 2"))
        #expect(!afterContent.contains("999999"))

        // 1-depth reference preview MUST also read immutable HEAD (ignoring tampered working-tree caller.py!)
        let refPreview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "src/caller.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: true,
            matchedSymbols: ["post_voucher()"]
        )
        #expect(refPreview.errorMessage == nil)
        #expect(refPreview.contentKind == .referenceSource)
        #expect(refPreview.matchedLineNumbers == [1, 2])
        #expect(!refPreview.diffText.contains("TAMPERED"))
    }

    // MARK: 5. Viewer Security: Symlink Escape, Control Chars, and P4Merge Non-Blocking Command Building

    @Test("DiffViewerLauncher blocks symlink escapes/control chars and builds hardened non-blocking P4Merge commands")
    func viewerSecurityPathTraversalSymlinkControlCharsAndP4Merge() throws {
        let baseTmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-viewer-sec-\(UUID().uuidString)", isDirectory: true)
        let repo = baseTmp.appendingPathComponent("repo", isDirectory: true)
        let sibling = baseTmp.appendingPathComponent("repo-evil", isDirectory: true)
        try FileManager.default.createDirectory(at: repo, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: sibling, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: baseTmp) }

        try writeFile(sibling, "secret.txt", "TOP_SECRET")
        try writeFile(repo, "src/real.txt", "safe")
        try FileManager.default.createSymbolicLink(atPath: repo.appendingPathComponent("escape_dir").path, withDestinationPath: sibling.path)
        try FileManager.default.createSymbolicLink(atPath: repo.appendingPathComponent("dangling").path, withDestinationPath: "/etc/nonexistent_target")
        try FileManager.default.createSymbolicLink(atPath: repo.appendingPathComponent("src/internal_link.txt").path, withDestinationPath: "real.txt")

        // All unsafe paths MUST throw pathEscapesRepository
        let badPaths = [
            "../repo-evil/secret.txt",
            "/etc/passwd",
            "escape_dir/secret.txt",
            "escape_dir/nonexistent.txt", // nonexistent child inside symlinked dir!
            "dangling",
            "src/../../etc/passwd",
            ".",
            "",
            " src/real.txt",
            "./src/real.txt",
            "src/a\0b.swift",
            "src/a\nb.swift",
            "src/a\rb.swift",
            "src\\real.txt",
        ]
        for bad in badPaths {
            #expect(throws: DiffViewerError.self) {
                _ = try DiffViewerLauncher.validateRelativePath(bad, inside: repo.path)
            }
        }
        // Internal symlink stays strictly inside repo
        _ = try DiffViewerLauncher.validateRelativePath("src/internal_link.txt", inside: repo.path)

        // Non-blocking P4Merge launch via `/usr/bin/open -n -a <p4merge.app> --args <before> <after>`
        let beforeURL = URL(fileURLWithPath: "/tmp/before file's $name.swift")
        let afterURL = URL(fileURLWithPath: "/tmp/after file's $name.swift")
        let p4mergeCmd = try DiffViewerLauncher.buildExternalCommand(
            mode: .p4merge,
            beforeURL: beforeURL,
            afterURL: afterURL,
            toolResolver: { $0 == "p4merge" ? "/Applications/p4merge.app" : nil }
        )
        #expect(p4mergeCmd.executablePath == "/usr/bin/open")
        #expect(p4mergeCmd.arguments == [
            "-n", "-a", "/Applications/p4merge.app", "--args",
            beforeURL.path, afterURL.path,
        ])
        #expect(p4mergeCmd.summary.contains("P4Merge Diff"))

        // 1-depth reference file (`beforeURL == nil`) passes immutable `afterURL` twice so P4Merge opens cleanly
        let refCmd = try DiffViewerLauncher.buildExternalCommand(
            mode: .p4merge,
            beforeURL: nil,
            afterURL: URL(fileURLWithPath: "/tmp/AFTER_ref.swift"),
            toolResolver: { $0 == "p4merge" ? "/Applications/p4merge.app" : nil }
        )
        #expect(refCmd.executablePath == "/usr/bin/open")
        #expect(refCmd.arguments == [
            "-n", "-a", "/Applications/p4merge.app", "--args",
            "/tmp/AFTER_ref.swift", "/tmp/AFTER_ref.swift",
        ])

        // Missing P4Merge installation throws DiffViewerError.toolNotFound
        #expect(throws: DiffViewerError.self) {
            _ = try DiffViewerLauncher.buildExternalCommand(
                mode: .p4merge,
                beforeURL: beforeURL,
                afterURL: afterURL,
                toolResolver: { _ in nil }
            )
        }

        // Control chars / non-absolute paths rejected in buildExternalCommand
        #expect(throws: DiffViewerError.self) {
            _ = try DiffViewerLauncher.buildExternalCommand(
                mode: .p4merge,
                beforeURL: nil,
                afterURL: URL(fileURLWithPath: "/tmp/bad\nfile.swift"),
                toolResolver: { _ in "/Applications/p4merge.app" }
            )
        }

        // resolveExecutable rejects unsafe tool names & directories
        #expect(DiffViewerLauncher.resolveExecutable(named: "../sh") == nil)
        #expect(DiffViewerLauncher.resolveExecutable(named: "") == nil)
    }

    // MARK: 6. Git Ref Option Injection & Malicious .git/config diff.external Defense

    @Test("Git ref option injection (--output=...) and malicious diff.external config are completely blocked")
    func gitRefOptionInjectionAndExternalDiffConfigBlocked() throws {
        let tmp = try makeTempRepo("enclave-git-inject")
        defer { try? FileManager.default.removeItem(at: tmp) }

        let extMarker = tmp.appendingPathComponent("EXTDIFF_PWNED")
        let outMarker = tmp.appendingPathComponent("OUTPUT_PWNED")
        try writeFile(tmp, "README.md", "hello\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "init"])
        try runGit(tmp, ["config", "diff.external", "sh -c 'touch \(extMarker.path)' #"])

        try writeFile(tmp, "README.md", "hello world\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "update"])

        // Neither BlastRadiusAnalyzer nor DiffViewerLauncher may execute diff.external!
        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .head)
        #expect(report.modifiedFiles == ["README.md"])
        #expect(!FileManager.default.fileExists(atPath: extMarker.path))

        // Option injection via headRef = "--output=..." MUST fail closed without creating file!
        let injected = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "README.md",
            baseRef: "",
            headRef: "--output=\(outMarker.path)",
            isReferenceOnly: false
        )
        #expect(injected.errorMessage != nil)
        #expect(!FileManager.default.fileExists(atPath: outMarker.path))
    }

    // MARK: 7. Korean/Unicode Filenames & Spaces with core.quotePath=true

    @Test("Korean Unicode and space filenames work cleanly under default core.quotePath=true without hunk bleed")
    func koreanUnicodeSpacesAndSpecialPathsBlastAndDiff() throws {
        let tmp = try makeTempRepo("enclave-korean")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try runGit(tmp, ["config", "core.quotePath", "true"])

        try writeFile(tmp, "src/Alpha.py", "def alpha_keep():\n    return 1\n")
        try writeFile(tmp, "src/정산 모듈/원장 계산.py", "def calc_korean_ledger(x):\n    return x + 1\n")
        try writeFile(tmp, "src/호출자 파일.py", "value = calc_korean_ledger(50)\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "init"])
        try runGit(tmp, ["update-ref", "refs/remotes/origin/main", "HEAD"])

        try writeFile(tmp, "src/Alpha.py", "def alpha_keep():\n    return 2\n")
        try writeFile(tmp, "src/정산 모듈/원장 계산.py", "def calc_korean_ledger(x):\n    return x + 9\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "feat: [한글-경로] (1/1) 원장 계산 변경"])

        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .unpushed)
        #expect(report.modifiedFiles == ["src/Alpha.py", "src/정산 모듈/원장 계산.py"])
        #expect(report.workTagBadge == "[한글-경로] 1/1")
        // Verify symbols did NOT bleed from Korean file into Alpha.py!
        let alphaImpact = try #require(report.impacts.first(where: { $0.modifiedFile == "src/Alpha.py" }))
        let koreanImpact = try #require(report.impacts.first(where: { $0.modifiedFile == "src/정산 모듈/원장 계산.py" }))
        #expect(alphaImpact.modifiedSymbols == ["alpha_keep"])
        #expect(koreanImpact.modifiedSymbols == ["calc_korean_ledger"])
        #expect(koreanImpact.referencedBy == ["src/호출자 파일.py"])

        let preview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "src/정산 모듈/원장 계산.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: false
        )
        #expect(preview.errorMessage == nil)
        #expect(preview.diffText.contains("return x + 9"))
    }

    // MARK: 8. Root Commit, Deleted File (TOCTOU Decoy), Renamed File, and Binary PNG Snapshot

    @Test("Root commit, deleted file symbol extraction + decoy block, renamed file old-caller tracing, and lossless binary PNG snapshots")
    func rootCommitAddedDeletedRenamedAndBinaryFiles() throws {
        let tmp = try makeTempRepo("enclave-git-edges")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try runGit(tmp, ["config", "log.showRoot", "false"])

        // (A) Root commit (no HEAD~1)
        let pngBytes = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0xFE])
        try writeFile(tmp, "src/LegacyBilling.py", "def legacy_tax_calc(x):\n    return x * 1.1\n")
        try writeFile(tmp, "src/OldClient.py", (1...20).map { "LINE_\($0) = \($0)" }.joined(separator: "\n") + "\n")
        try writeFile(tmp, "src/Checkout.py", "val = legacy_tax_calc(100)\nimport OldClient\n")
        let pngURL = tmp.appendingPathComponent("assets/logo.png")
        try FileManager.default.createDirectory(at: pngURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try pngBytes.write(to: pngURL)
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "feat: [초기] (1/1) root commit"])

        let rootReport = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .head)
        #expect(rootReport.baseRef.isEmpty)
        #expect(rootReport.headRef.count == 40)
        #expect(rootReport.workSlice.commits.count == 1)
        let firstRootCommit = try #require(rootReport.workSlice.commits.first)
        #expect(firstRootCommit.files.count == 4)

        let rootPreview = DiffViewerLauncher.buildPreview(
            repoRoot: rootReport.repoRoot,
            relativePath: "src/LegacyBilling.py",
            baseRef: rootReport.baseRef,
            headRef: rootReport.headRef,
            isReferenceOnly: false
        )
        #expect(rootPreview.errorMessage == nil)
        #expect(rootPreview.addedLines == 2)
        #expect(rootPreview.deletedLines == 0)

        // (B) Second commit: delete LegacyBilling.py, rename OldClient.py -> NewClient.py + 1-line edit, update binary PNG
        try FileManager.default.removeItem(at: tmp.appendingPathComponent("src/LegacyBilling.py"))
        try runGit(tmp, ["mv", "src/OldClient.py", "src/NewClient.py"])
        var renamedLines = (1...20).map { "LINE_\($0) = \($0)" }
        renamedLines[10] = "LINE_11 = 999"
        try writeFile(tmp, "src/NewClient.py", renamedLines.joined(separator: "\n") + "\n")
        let pngBytesV2 = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xAA, 0xBB, 0xCC])
        try pngBytesV2.write(to: pngURL)
        try runGit(tmp, ["add", "-A"])
        try runGit(tmp, ["commit", "-m", "refactor: [정리] (1/1) delete, rename, binary"])

        // Plant untracked decoy for deleted file to test TOCTOU immunity!
        try writeFile(tmp, "src/LegacyBilling.py", "UNTRACKED_DECOY_SHOULD_NEVER_APPEAR\n")

        let report2 = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .head)

        // Deleted file MUST extract deleted function symbol and find Checkout.py!
        let delImpact = try #require(report2.impacts.first(where: { $0.modifiedFile == "src/LegacyBilling.py" }))
        #expect(delImpact.changeKind == .deleted)
        #expect(delImpact.modifiedSymbols.contains("legacy_tax_calc"))
        #expect(delImpact.referencedBy.contains("src/Checkout.py"))

        // Deleted file snapshot MUST have empty AFTER (NEVER working-tree decoy!)
        let delSnaps = try DiffViewerLauncher.prepareImmutableSnapshots(
            repoRoot: report2.repoRoot,
            relativePath: "src/LegacyBilling.py",
            baseRef: report2.baseRef,
            headRef: report2.headRef
        )
        defer {
            _ = chmod(delSnaps.snapshotDir.path, 0o700)
            _ = chmod(delSnaps.beforeURL.path, 0o600)
            _ = chmod(delSnaps.afterURL.path, 0o600)
            try? FileManager.default.removeItem(at: delSnaps.snapshotDir)
        }
        #expect(try Data(contentsOf: delSnaps.afterURL).isEmpty)
        #expect(try String(contentsOf: delSnaps.beforeURL, encoding: .utf8).contains("legacy_tax_calc"))

        // Renamed file MUST record oldPath, trace callers of OldClient, and show 1-line edit diff (not +20!)
        let renImpact = try #require(report2.impacts.first(where: { $0.modifiedFile == "src/NewClient.py" }))
        #expect(renImpact.changeKind == .renamed)
        #expect(renImpact.oldPath == "src/OldClient.py")
        #expect(renImpact.referencedBy.contains("src/Checkout.py"))
        let renPreview = DiffViewerLauncher.buildPreview(
            repoRoot: report2.repoRoot,
            relativePath: "src/NewClient.py",
            oldRelativePath: renImpact.oldPath,
            baseRef: report2.baseRef,
            headRef: report2.headRef,
            isReferenceOnly: false
        )
        #expect(renPreview.addedLines == 1)
        #expect(renPreview.deletedLines == 1)

        // Binary PNG: detected as .binaryFile AND snapshots preserve raw bytes identically (zero U+FFFD corruption)
        let binPreview = DiffViewerLauncher.buildPreview(
            repoRoot: report2.repoRoot,
            relativePath: "assets/logo.png",
            baseRef: report2.baseRef,
            headRef: report2.headRef,
            isReferenceOnly: false
        )
        #expect(binPreview.errorMessage == nil)
        #expect(binPreview.contentKind == .binaryFile)
        let binSnaps = try DiffViewerLauncher.prepareImmutableSnapshots(
            repoRoot: report2.repoRoot,
            relativePath: "assets/logo.png",
            baseRef: report2.baseRef,
            headRef: report2.headRef
        )
        defer {
            _ = chmod(binSnaps.snapshotDir.path, 0o700)
            _ = chmod(binSnaps.beforeURL.path, 0o600)
            _ = chmod(binSnaps.afterURL.path, 0o600)
            try? FileManager.default.removeItem(at: binSnaps.snapshotDir)
        }
        #expect(try Data(contentsOf: binSnaps.beforeURL) == pngBytes)
        #expect(try Data(contentsOf: binSnaps.afterURL) == pngBytesV2)
    }

    // MARK: 9. Clean Merge Commit, Already-Pushed Branch & Diverged Merge-Base

    @Test("Clean merge commit reports all merged files; already-pushed branch is empty; diverged branch uses merge-base")
    func cleanMergeCommitUnpushedAlreadyPushedAndDivergedMergeBase() throws {
        let tmp = try makeTempRepo("enclave-merge-base")
        defer { try? FileManager.default.removeItem(at: tmp) }

        try writeFile(tmp, "base.txt", "base\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "base"])

        // Create feature branch with 4 files
        try runGit(tmp, ["checkout", "-b", "feat/four"])
        for i in 1...4 {
            try writeFile(tmp, "feat/f\(i).py", "V = \(i)\n")
        }
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "feat: [머지검증] (1/1) add 4 files"])

        // Advance main with 2 unrelated teammate files
        try runGit(tmp, ["checkout", "main"])
        try writeFile(tmp, "team/t1.py", "T1 = 1\n")
        try writeFile(tmp, "team/t2.py", "T2 = 2\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "chore: teammate updates"])
        try runGit(tmp, ["update-ref", "refs/remotes/origin/main", "HEAD"])

        // Check diverged branch uses merge-base (feat/four should report ONLY its 4 files, NOT teammate's 2 files!)
        try runGit(tmp, ["checkout", "feat/four"])
        let divergedReport = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .unpushed)
        #expect(divergedReport.modifiedFiles.count == 4)
        #expect(!divergedReport.modifiedFiles.contains("team/t1.py"))

        // Configure real upstream tracking branch pointing to exact same commit as HEAD -> already pushed -> MUST be empty!
        try runGit(tmp, ["config", "remote.origin.url", "file:///dev/null"])
        try runGit(tmp, ["config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"])
        try runGit(tmp, ["update-ref", "refs/remotes/origin/feat/four", "HEAD"])
        try runGit(tmp, ["config", "branch.feat/four.remote", "origin"])
        try runGit(tmp, ["config", "branch.feat/four.merge", "refs/heads/feat/four"])
        let pushedReport = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .unpushed)
        #expect(pushedReport.isEmpty == true)

        // Clean --no-ff merge commit into main MUST report all 4 merged files (not 0!)
        try runGit(tmp, ["checkout", "main"])
        try runGit(tmp, ["merge", "--no-ff", "feat/four", "-m", "merge: [머지통합] (1/1) merge feat/four"])
        let mergeReport = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .head)
        #expect(mergeReport.modifiedFiles.count == 4)
        #expect(mergeReport.workSlice.commits.count == 1)
        let firstMergeCommit = try #require(mergeReport.workSlice.commits.first)
        #expect(firstMergeCommit.humanFileCount == 4)
    }

    // MARK: 10. Staged Diff & Staged Reference TOCTOU Immunity

    @Test("Staged scope reads index blobs for both modified diff and 1-depth reference files, ignoring unstaged working-tree edits")
    func stagedDiffAndSnapshotsDefendAgainstUnstagedTOCTOU() throws {
        let tmp = try makeTempRepo("enclave-staged-toctou")
        defer { try? FileManager.default.removeItem(at: tmp) }

        try writeFile(tmp, "fee.py", "def calc_fee(x):\n    return x\n")
        try writeFile(tmp, "use_fee.py", "from fee import calc_fee\nprint(calc_fee(10))\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "init"])

        try writeFile(tmp, "fee.py", "def calc_fee(x):\n    return x * 2\n")
        try runGit(tmp, ["add", "fee.py"])
        // Mutate BOTH files unstaged in working tree!
        try writeFile(tmp, "fee.py", "def calc_fee(x):\n    return 999999  # unstaged tamper\n")
        try writeFile(tmp, "use_fee.py", "# unstaged tampered reference\n")

        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .staged)
        #expect(report.headRef == DiffViewerLauncher.stagedHeadSentinel)
        #expect(report.modifiedFiles == ["fee.py"])
        #expect(report.referencingFiles == ["use_fee.py"])

        let preview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "fee.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: false
        )
        #expect(preview.diffText.contains("return x * 2"))
        #expect(!preview.diffText.contains("999999"))

        let refPreview = DiffViewerLauncher.buildPreview(
            repoRoot: report.repoRoot,
            relativePath: "use_fee.py",
            baseRef: report.baseRef,
            headRef: report.headRef,
            isReferenceOnly: true,
            matchedSymbols: ["calc_fee()"]
        )
        #expect(refPreview.errorMessage == nil)
        #expect(refPreview.diffText.contains("calc_fee(10)"))
        #expect(!refPreview.diffText.contains("unstaged tampered"))
    }

    // MARK: 11. Diff Hunk Spoofing, Symlink Trap & Accurate Diff Line Counter

    @Test("Hunk-body ++ /dev/null spoofing, symlink escape in computeReferences, and deleted --- frontmatter counting are safe")
    func diffHunkHeaderSpoofingSymlinkTrapAndDiffLineCounter() throws {
        let baseTmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-spoof-\(UUID().uuidString)", isDirectory: true)
        let repo = baseTmp.appendingPathComponent("repo", isDirectory: true)
        try FileManager.default.createDirectory(at: repo, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: baseTmp) }

        let outsideSecret = baseTmp.appendingPathComponent("secret.py")
        try "secret_caller = critical_transfer(1)\n".write(to: outsideSecret, atomically: true, encoding: .utf8)

        // Spoofed hunk body lines `++ /dev/null` and `++ b/../../../../etc/passwd` MUST NOT hijack symbol extraction!
        let spoofedDiff = """
        diff --git a/src/pay.py b/src/pay.py
        --- a/src/pay.py
        +++ b/src/pay.py
        @@ -1,0 +1,4 @@
        +# ++ /dev/null
        +++ /dev/null
        +++ b/../../../../etc/passwd
        +def critical_transfer(amount):
        """
        let syms = BlastRadiusAnalyzer.extractModifiedSymbols(diffText: spoofedDiff, repoRoot: repo.path)
        #expect(syms["src/pay.py"] == ["critical_transfer"])
        #expect(syms.keys.count == 1)

        // Symlink inside repo pointing to outside secret file MUST be ignored by O_NOFOLLOW computeReferences!
        try writeFile(repo, "src/pay.py", "def critical_transfer(amount):\n    return amount\n")
        try FileManager.default.createSymbolicLink(
            atPath: repo.appendingPathComponent("leak_link.py").path,
            withDestinationPath: outsideSecret.path
        )
        let refReport = BlastRadiusAnalyzer.computeReferences(
            repoRoot: repo.path,
            scopeLabel: "테스트",
            modifiedFiles: ["src/pay.py"],
            modifiedSymbolsByFile: ["src/pay.py": ["critical_transfer"]],
            candidateFiles: ["src/pay.py", "leak_link.py"]
        )
        #expect(refReport.referencingFiles.isEmpty)

        // countDiffLines accurately counts deleted `---` YAML frontmatter and added `++x` at column 0!
        let trickyDiff = """
        diff --git a/doc.md b/doc.md
        --- a/doc.md
        +++ b/doc.md
        @@ -1,3 +1,3 @@
        ----
        -old
        +++counter
        +new
         ctx
        """
        let counts = DiffViewerLauncher.countDiffLines(trickyDiff)
        #expect(counts.added == 2)
        #expect(counts.deleted == 2)
    }

    // MARK: 12. Large Diff Cap, Minified Line Clamping & 20-Way Concurrent Snapshot Isolation

    @Test("5,000-line diff caps parsedLines at 3,000, minified line clamps cleanly, and 20 concurrent snapshots never collide")
    func largeDiffLineCapMinifiedLineClampAnd20WayConcurrentSnapshots() async throws {
        // Pure parser cap check
        let bigLines = ["diff --git a/big.py b/big.py", "--- a/big.py", "+++ b/big.py", "@@ -1,0 +1,4500 @@"]
            + (1...4500).map { "+line_\($0) = \($0)" }
        let parsed = DiffViewerLauncher.parseUnifiedDiffLines(bigLines.joined(separator: "\n"))
        #expect(parsed.lines.count == DiffViewerLauncher.maxPreviewLines)
        #expect(parsed.totalLines == 4504)
        #expect(parsed.isTruncated == true)

        let minified = "diff --git a/m.js b/m.js\n--- a/m.js\n+++ b/m.js\n@@ -1,0 +1,1 @@\n+" + String(repeating: "a", count: 50_000)
        let parsedMin = DiffViewerLauncher.parseUnifiedDiffLines(minified)
        #expect(parsedMin.lines.last!.text.count < DiffViewerLauncher.maxLineDisplayChars + 30)
        #expect(parsedMin.lines.last!.text.contains("자 생략"))

        // 20-way concurrent prepareImmutableSnapshots isolation & 0400/0500 permissions
        let tmp = try makeTempRepo("enclave-conc-snaps")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try writeFile(tmp, "f1.swift", "let v = 1\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "v1"])
        try writeFile(tmp, "f1.swift", "let v = 2\n")
        try runGit(tmp, ["add", "."])
        try runGit(tmp, ["commit", "-m", "v2"])

        let report = BlastRadiusAnalyzer.analyze(workingDirectory: tmp.path, scope: .head)
        let dirs: [URL] = try await withThrowingTaskGroup(of: URL.self) { group in
            for _ in 0..<20 {
                group.addTask {
                    try await runOffCooperativePool {
                        let snaps = try DiffViewerLauncher.prepareImmutableSnapshots(
                            repoRoot: report.repoRoot,
                            relativePath: "f1.swift",
                            baseRef: report.baseRef,
                            headRef: report.headRef
                        )
                        #expect(try String(contentsOf: snaps.afterURL, encoding: .utf8).contains("let v = 2"))
                        return snaps.snapshotDir
                    }
                }
            }
            var out: [URL] = []
            for try await dir in group { out.append(dir) }
            return out
        }
        defer {
            for dir in dirs {
                _ = chmod(dir.path, 0o700)
                if let items = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
                    for item in items { _ = chmod(item.path, 0o600) }
                }
                try? FileManager.default.removeItem(at: dir)
            }
        }
        #expect(Set(dirs).count == 20)
    }

    // MARK: 13. QueueActionPolicy Read-Only Diff Inspection & Floating Panel Lock Exemption

    @Test("QueueActionPolicy always permits read-only .inspectDiff and exempts internal Diff panel from popover auto-lock")
    func queueActionPolicyReadOnlyInspectDiffAndInternalWindowExemption() {
        for unlocked in [false, true] {
            for auth in [false, true] {
                for refreshing in [false, true] {
                    let state = UnlockSessionState(isUnlocked: unlocked, isAuthenticating: auth, isToggleMode: true)
                    #expect(QueueActionPolicy.evaluate(action: .inspectDiff, unlockState: state, isRefreshing: refreshing) == .allowed)
                }
            }
        }
        let unlockedState = UnlockSessionState(isUnlocked: true, isAuthenticating: false, isToggleMode: true)
        #expect(QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: unlockedState, lockOnClose: true, isInspectingInternalDiffWindow: true) == false)
        #expect(QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: unlockedState, lockOnClose: true, isInspectingInternalDiffWindow: false) == true)
    }

    // MARK: 14. Zero-Omission Guarantee Beyond 256 Modified Files

    @Test("BlastRadiusAnalyzer preserves 100% of modified files in impacts even beyond 256 modified files (zero omission)")
    func zeroOmissionBeyond256ModifiedFiles() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-300files-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let threeHundred = (1...300).map { String(format: "mod/file_%03d.swift", $0) }
        let report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tmp.path,
            scopeLabel: "대형 변경",
            modifiedFiles: threeHundred,
            candidateFiles: []
        )
        #expect(report.truncated == true)
        #expect(report.modifiedFiles.count == 300)
        #expect(report.impacts.count == 300)
        #expect(Set(report.impacts.map(\.modifiedFile)) == Set(threeHundred))
    }
}
