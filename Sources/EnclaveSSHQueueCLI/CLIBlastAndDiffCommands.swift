// ---
// title: CLIBlastAndDiffCommands
// description: CLI 3계층 폭발 반경 분석(blast) 서브커맨드 핸들러 및 범위 파서
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] blast 서브커맨드의 인자 검증(--depth 1|2, --max-files, --max-refs), JSON/텍스트 포매팅,
//   정밀도 티어·호출자 함수 표시 로직을 main.swift 및 diff 명령(CLIDiffCommand)과 분리해 관리한다.
// [동작] BlastRadiusAnalyzer를 호출해 SEMANTIC/AST/LEXICAL 정밀도·호출 간선·분할 계획을 JSON 또는 사람용 텍스트로 출력한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift의 blast 종단간 테스트로 검증한다.
// [한계] --depth 옵션은 1 또는 2만 허용하며 대규모 변경 임계 초과 + --fail-on-large 시 종료 코드 3을 반환한다.

import EnclaveSSHQueueCore
import Foundation

private struct BlastDTO: Encodable {
    let repo_root: String
    let scope: String
    let base_ref: String
    let head_ref: String
    let max_depth: Int
    let analysis_tier: String
    let call_graph_providers: [String]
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
    let call_edges: [CallGraphEdge]
    let commits: [SliceCommitInfo]
    let suggested_splits: [SplitSliceBucket]
    let truncated: Bool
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

    guard let maxDepth = parseDepthOption(args.options["--depth"]) else { return 2 }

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
        maxModifiedFiles: maxFiles,
        maxDepth: maxDepth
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

private func parseDepthOption(_ rawValue: String?) -> Int? {
    guard let rawValue else { return 1 }
    guard let parsed = Int(rawValue), parsed == 1 || parsed == 2 else {
        fputs("오류: --depth 값은 1 또는 2만 허용됩니다: \(rawValue)\n", stderr)
        return nil
    }
    return parsed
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
        max_depth: report.maxDepth,
        analysis_tier: report.analysisTier.rawValue,
        call_graph_providers: report.callGraphProviders,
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
        call_edges: report.callEdges,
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
    if !report.callGraphProviders.isEmpty {
        print("분석 엔진: \(report.analysisTierBadge) (\(report.callGraphProviders.joined(separator: ", "))) · 탐색 깊이 \(report.maxDepth)-depth")
    }
    if isLargeChange {
        print(
            "경고: 대규모 변경 임계치 초과 — 영향 범위 3~5파일 압축 권장 "
                + "(사람 수정 \(report.workSlice.humanModifiedFiles.count)/\(maxFiles), "
                + "생성물 \(report.workSlice.generatedModifiedFiles.count)개, "
                + "\(report.maxDepth)-depth 참조 \(report.referencingFiles.count)/\(maxRefs))"
        )
    }
    if let guidance = report.workSlice.budgetGuidance {
        print("안내: \(sanitizeTerminalText(guidance))")
    }
    printBlastCommits(report.workSlice.commits)
    printBlastImpacts(report.impacts, maxDepth: report.maxDepth)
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

private func printBlastImpacts(_ impacts: [BlastRadiusFileImpact], maxDepth: Int) {
    for impact in impacts {
        let isGenerated = ApprovalSlicePolicy.isGeneratedPath(impact.modifiedFile)
        let marker = isGenerated ? "G" : impact.changeKind.rawValue
        let deltaSummary = impact.lineDeltaBadge.isEmpty ? "" : " (\(impact.lineDeltaBadge))"
        let symbolSummary = impact.modifiedSymbols.isEmpty
            ? (isGenerated ? " [generated]" : "")
            : " [\(impact.modifiedSymbols.joined(separator: ", "))]"
        let renameNote = impact.oldPath.map { " ← \($0)" } ?? ""
        print(sanitizeTerminalText("\(marker) \(impact.modifiedFile)\(deltaSummary)\(symbolSummary)\(renameNote)"))
        if impact.references.isEmpty {
            print("  ↳ \(maxDepth)-depth 참조 파일 없음")
            continue
        }
        for reference in impact.references {
            let formattedDetail = formatReferenceDetail(reference)
            print(sanitizeTerminalText("  ↳ \(reference.file)\(formattedDetail)"))
        }
    }
}

private func formatReferenceDetail(_ reference: BlastRadiusReference) -> String {
    var segments: [String] = []
    if reference.depth >= 2 {
        segments.append("\(reference.depth)-depth")
    }
    if !reference.callerSymbols.isEmpty {
        segments.append("from \(reference.callerSymbols.joined(separator: ", "))")
    }
    if !reference.matchedSymbols.isEmpty {
        segments.append("→ \(reference.matchedSymbols.joined(separator: ", "))")
    }
    guard !segments.isEmpty else { return "" }
    return " (\(segments.joined(separator: " "))) \(reference.analysisTier.badgeLabel)"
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
