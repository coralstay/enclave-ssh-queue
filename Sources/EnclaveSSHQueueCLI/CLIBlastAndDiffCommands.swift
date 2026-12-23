// ---
// title: CLIBlastAndDiffCommands
// description: CLI 폭발 반경 분석(blast) 및 불변 Git Diff 실행(diff) 서브커맨드 핸들러
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] blast와 diff 서브커맨드의 인자 검증, JSON/텍스트 포매팅, P4Merge 실행 경로를
//   main.swift에서 분리해 출력 스키마와 오류 코드를 독립적으로 관리한다.
// [동작] BlastRadiusAnalyzer와 DiffViewerLauncher를 호출해 JSON/사람용 보고서, --stdout Diff, P4Merge 실행을 처리한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift의 blast/diff 종단간 테스트로 검증한다.
// [한계] --stdout 미지정 시 P4Merge 외부 실행은 호스트 macOS에 P4Merge 설치가 필요하다.

import EnclaveSSHQueueCore
import Foundation

private struct BlastDTO: Encodable {
    let repo_root: String
    let scope: String
    let base_ref: String
    let head_ref: String
    let summary: String
    let button_badge: String
    let work_tag: String?
    let distinct_work_names: [String]
    let budget_guidance: String?
    let large_change: Bool
    let max_modified_files: Int
    let max_referencing_files: Int
    let human_modified_files: [String]
    let generated_modified_files: [String]
    let modified_files: [String]
    let modified_symbols: [String]
    let referencing_files: [String]
    let impacts: [BlastRadiusFileImpact]
    let commits: [SliceCommitInfo]
    let suggested_splits: [SplitSliceBucket]
    let truncated: Bool
}

private struct ResolvedDiffContext {
    let repoRoot: String
    let baseRef: String
    let headRef: String
    let oldRelativePath: String?
    let matchedSymbols: [String]
    let isKnownChanged: Bool
}

internal func parseBlastScope(flags: Set<String>) -> Result<BlastScope, CLIParseError> {
    let scopeFlags = ["--staged", "--unpushed", "--head"].filter { flags.contains($0) }
    if scopeFlags.count > 1 {
        return .failure(CLIParseError(message: "범위 옵션은 하나만 지정할 수 있습니다: \(scopeFlags.joined(separator: ", "))"))
    }
    if flags.contains("--staged") { return .success(.staged) }
    if flags.contains("--unpushed") { return .success(.unpushed) }
    if flags.contains("--head") { return .success(.head) }
    return .success(.auto)
}

internal func handleBlast(args: CLIArgs) throws -> Int32 {
    if !args.positional.isEmpty {
        fputs("오류: blast 서브커맨드는 위치 인자를 받지 않습니다: \(args.positional.joined(separator: " "))\n", stderr)
        return 2
    }
    let scope: BlastScope
    switch parseBlastScope(flags: args.flags) {
    case let .success(parsed):
        scope = parsed
    case let .failure(error):
        fputs("오류: \(error.message)\n", stderr)
        return 2
    }

    guard let maxFiles = parseNonNegativeIntOption(
        args.options["--max-files"],
        optionName: "--max-files",
        defaultValue: BlastRadiusReport.defaultLargeModifiedFileThreshold
    ) else { return 2 }

    guard let maxRefs = parseNonNegativeIntOption(
        args.options["--max-refs"],
        optionName: "--max-refs",
        defaultValue: BlastRadiusReport.defaultLargeReferencingFileThreshold
    ) else { return 2 }

    let repoPath = args.options["--repo"] ?? FileManager.default.currentDirectoryPath
    let explicitWork = args.options["--work"]
    let report = BlastRadiusAnalyzer.analyze(
        workingDirectory: repoPath,
        scope: scope,
        explicitWorkName: explicitWork,
        maxModifiedFiles: maxFiles
    )
    if report.repoRoot.isEmpty {
        fputs("오류: 유효한 Git 저장소가 아닙니다: \(repoPath)\n", stderr)
        return 1
    }

    let isLargeChange = report.isLargeChange(maxModifiedFiles: maxFiles, maxReferencingFiles: maxRefs)
    let splitBuckets = computeSuggestedSplits(
        report: report,
        explicitWork: explicitWork,
        shouldPlanSplit: args.flags.contains("--plan-split") || isLargeChange,
        maxFiles: maxFiles
    )

    if args.flags.contains("--json") {
        try printBlastJSON(
            report: report,
            isLargeChange: isLargeChange,
            maxFiles: maxFiles,
            maxRefs: maxRefs,
            splitBuckets: splitBuckets
        )
    } else {
        printBlastHumanReadable(
            report: report,
            repoPath: repoPath,
            isLargeChange: isLargeChange,
            maxFiles: maxFiles,
            maxRefs: maxRefs,
            splitBuckets: splitBuckets
        )
    }

    return (args.flags.contains("--fail-on-large") && isLargeChange) ? 3 : 0
}

internal func handleDiff(args: CLIArgs) throws -> Int32 {
    guard let relativePath = args.positional.first, !relativePath.isEmpty else {
        fputs("오류: diff 대상 파일 상대 경로를 지정하세요. 예: enclave-ssh-queue diff Sources/Foo.swift\n", stderr)
        return 2
    }
    if args.positional.count > 1 {
        fputs("오류: diff 대상 파일은 하나만 지정할 수 있습니다.\n", stderr)
        return 2
    }
    let scope: BlastScope
    switch parseBlastScope(flags: args.flags) {
    case let .success(parsed):
        scope = parsed
    case let .failure(error):
        fputs("오류: \(error.message)\n", stderr)
        return 2
    }

    let viewerRawValue = args.options["--viewer"] ?? FileViewerMode.p4merge.rawValue
    guard let viewerMode = FileViewerMode(rawValue: viewerRawValue) else {
        fputs("오류: 지원하지 않는 --viewer 값입니다: \(viewerRawValue) (p4merge)\n", stderr)
        return 2
    }

    let repoPath = args.options["--repo"] ?? FileManager.default.currentDirectoryPath
    let isReferenceOnly = args.flags.contains("--ref")
    guard let context = resolveDiffContext(
        repoPath: repoPath,
        relativePath: relativePath,
        scope: scope,
        isReferenceOnly: isReferenceOnly
    ) else {
        fputs("오류: 유효한 Git 저장소가 아닙니다: \(repoPath)\n", stderr)
        return 1
    }

    if args.flags.contains("--stdout") {
        return printStdoutDiffPreview(
            context: context,
            relativePath: relativePath,
            isReferenceOnly: isReferenceOnly
        )
    }

    let launchResult = DiffViewerLauncher.launchExternal(
        mode: viewerMode,
        repoRoot: context.repoRoot,
        relativePath: relativePath,
        oldRelativePath: context.oldRelativePath,
        baseRef: context.baseRef,
        headRef: context.headRef,
        isReferenceOnly: isReferenceOnly
    )
    switch launchResult {
    case let .success(summary):
        print("뷰어 열기 완료: \(sanitizeTerminalText(summary))")
        return 0
    case let .failure(error):
        fputs("오류: \(error.localizedDescription)\n", stderr)
        return 1
    }
}

private func parseNonNegativeIntOption(_ rawValue: String?, optionName: String, defaultValue: Int) -> Int? {
    guard let rawValue else { return defaultValue }
    guard let parsed = Int(rawValue), parsed >= 0 else {
        fputs("오류: \(optionName)는 0 이상의 정수여야 합니다: \(rawValue)\n", stderr)
        return nil
    }
    return parsed
}

private func computeSuggestedSplits(
    report: BlastRadiusReport,
    explicitWork: String?,
    shouldPlanSplit: Bool,
    maxFiles: Int
) -> [SplitSliceBucket] {
    guard shouldPlanSplit else { return [] }
    let workLabel = explicitWork ?? report.workSlice.primaryWorkTag?.workName ?? ApprovalSlicePolicy.defaultWorkName
    return ApprovalSlicePolicy.suggestSplitPlan(
        modifiedFiles: report.modifiedFiles,
        impacts: report.impacts,
        workName: workLabel,
        maxFilesPerSlice: maxFiles
    )
}

private func printBlastJSON(
    report: BlastRadiusReport,
    isLargeChange: Bool,
    maxFiles: Int,
    maxRefs: Int,
    splitBuckets: [SplitSliceBucket]
) throws {
    let dto = BlastDTO(
        repo_root: report.repoRoot,
        scope: report.scopeLabel,
        base_ref: report.baseRef,
        head_ref: report.headRef,
        summary: report.summaryLine,
        button_badge: report.buttonBadge,
        work_tag: report.workTagBadge,
        distinct_work_names: report.workSlice.distinctWorkNames,
        budget_guidance: report.workSlice.budgetGuidance,
        large_change: isLargeChange,
        max_modified_files: maxFiles,
        max_referencing_files: maxRefs,
        human_modified_files: report.workSlice.humanModifiedFiles,
        generated_modified_files: report.workSlice.generatedModifiedFiles,
        modified_files: report.modifiedFiles,
        modified_symbols: report.modifiedSymbols,
        referencing_files: report.referencingFiles,
        impacts: report.impacts,
        commits: report.workSlice.commits,
        suggested_splits: splitBuckets,
        truncated: report.truncated
    )
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(dto)
    print(String(decoding: data, as: UTF8.self))
}

private func printBlastHumanReadable(
    report: BlastRadiusReport,
    repoPath: String,
    isLargeChange: Bool,
    maxFiles: Int,
    maxRefs: Int,
    splitBuckets: [SplitSliceBucket]
) {
    guard !report.isEmpty else {
        print("수정된 추적 파일이 없습니다 (\(sanitizeTerminalText(repoPath))).")
        return
    }
    print(sanitizeTerminalText(report.summaryLine))
    if isLargeChange {
        print(
            "경고: 대규모 변경 임계치 초과 — 폭발 반경 3~5파일 압축 권장 "
                + "(사람 수정 \(report.workSlice.humanModifiedFiles.count)/\(maxFiles), "
                + "생성물 \(report.workSlice.generatedModifiedFiles.count)개, "
                + "1-depth 참조 \(report.referencingFiles.count)/\(maxRefs))"
        )
    }
    if let guidance = report.workSlice.budgetGuidance {
        print("안내: \(sanitizeTerminalText(guidance))")
    }
    printBlastCommits(report.workSlice.commits)
    printBlastImpacts(report.impacts)
    printBlastSplitPlan(splitBuckets)
}

private func printBlastCommits(_ commits: [SliceCommitInfo]) {
    guard !commits.isEmpty else { return }
    print("커밋 목록 (\(commits.count)건 · 전수 표시):")
    for commit in commits {
        let tagPart = commit.workTag.map { "\($0.badgeLabel) " } ?? ""
        let budgetMark = commit.exceedsBudget ? " [상한초과]" : ""
        print(
            "  \(commit.shortSHA) \(sanitizeTerminalText(tagPart))\(sanitizeTerminalText(commit.subject)) "
                + "(\(commit.humanFileCount)파일\(budgetMark))"
        )
    }
}

private func printBlastImpacts(_ impacts: [BlastRadiusFileImpact]) {
    for impact in impacts {
        let isGenerated = ApprovalSlicePolicy.isGeneratedPath(impact.modifiedFile)
        let marker = isGenerated ? "G" : impact.changeKind.rawValue
        let symbolSummary = impact.modifiedSymbols.isEmpty
            ? (isGenerated ? " [generated]" : "")
            : " [\(impact.modifiedSymbols.joined(separator: ", "))]"
        let renameNote = impact.oldPath.map { " ← \($0)" } ?? ""
        print(sanitizeTerminalText("\(marker) \(impact.modifiedFile)\(symbolSummary)\(renameNote)"))
        if impact.references.isEmpty {
            print("  ↳ 1-depth 참조 파일 없음")
            continue
        }
        for reference in impact.references {
            let matched = reference.matchedSymbols.isEmpty ? "" : " (\(reference.matchedSymbols.joined(separator: ", ")))"
            print(sanitizeTerminalText("  ↳ \(reference.file)\(matched)"))
        }
    }
}

private func printBlastSplitPlan(_ splitBuckets: [SplitSliceBucket]) {
    guard !splitBuckets.isEmpty else { return }
    print("")
    print("3~5파일 분할 승인 계획 (\(splitBuckets.count)개 슬라이스 · 전수 파일 포함):")
    for bucket in splitBuckets {
        print("  \(sanitizeTerminalText(bucket.suggestedCommitSubject))")
        for file in bucket.files {
            print("    - \(sanitizeTerminalText(file))")
        }
    }
}

private func resolveDiffContext(
    repoPath: String,
    relativePath: String,
    scope: BlastScope,
    isReferenceOnly: Bool
) -> ResolvedDiffContext? {
    if isReferenceOnly {
        let report = BlastRadiusAnalyzer.analyze(workingDirectory: repoPath, scope: scope)
        guard !report.repoRoot.isEmpty else { return nil }
        var matchedSymbolSet: Set<String> = []
        for impact in report.impacts {
            for reference in impact.references where reference.file == relativePath {
                matchedSymbolSet.formUnion(reference.matchedSymbols)
            }
        }
        return ResolvedDiffContext(
            repoRoot: report.repoRoot,
            baseRef: report.baseRef,
            headRef: report.headRef,
            oldRelativePath: nil,
            matchedSymbols: Array(matchedSymbolSet).sorted(),
            isKnownChanged: true
        )
    }

    guard let resolved = BlastRadiusAnalyzer.resolveScope(workingDirectory: repoPath, scope: scope) else {
        return nil
    }
    return ResolvedDiffContext(
        repoRoot: resolved.repoRoot,
        baseRef: resolved.baseRef,
        headRef: resolved.headRef,
        oldRelativePath: resolved.renameOldPaths[relativePath],
        matchedSymbols: [],
        isKnownChanged: resolved.changeKinds[relativePath] != nil
    )
}

private func printStdoutDiffPreview(
    context: ResolvedDiffContext,
    relativePath: String,
    isReferenceOnly: Bool
) -> Int32 {
    let preview = DiffViewerLauncher.buildPreview(
        repoRoot: context.repoRoot,
        relativePath: relativePath,
        oldRelativePath: context.oldRelativePath,
        baseRef: context.baseRef,
        headRef: context.headRef,
        isReferenceOnly: isReferenceOnly,
        matchedSymbols: context.matchedSymbols
    )
    if let errorMessage = preview.errorMessage {
        fputs("오류: \(errorMessage)\n", stderr)
        return 1
    }
    if !isReferenceOnly && preview.contentKind == .emptyNoChanges && !context.isKnownChanged {
        let diskPath = URL(fileURLWithPath: context.repoRoot).appendingPathComponent(relativePath).path
        if !FileManager.default.fileExists(atPath: diskPath) {
            fputs("오류: 대상 파일을 찾을 수 없습니다: \(relativePath)\n", stderr)
            return 1
        }
    }
    print(preview.diffText)
    return 0
}
