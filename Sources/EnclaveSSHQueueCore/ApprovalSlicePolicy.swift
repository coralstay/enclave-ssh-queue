// ---
// title: ApprovalSlicePolicy
// description: 3~5개 파일 폭발 반경 압축 정책, [업무이름] (k/N) 태그 파싱 및 예산 평가 순수 모듈
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-23'
// ---
// [왜] 승인 게이트 1회당 수정 파일이 과도하면 검토자가 변경 의도를 파악하기 어렵고,
//   실행 가능한 소스 코드를 generated 경로로 위장하거나 가짜 다중 커밋 태그로 5파일 상한을 우회할 위험이 있다.
// [동작] 비실행 잠금파일·원시 데이터 리포트만 생성물로 분류하고, 강제 언래핑 없이 컴파일한 정규식으로
//   [업무이름] (k/N) 태그를 파싱해 다중 커밋 예산과 범위 배지를 평가한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 경계·우회 차단 단위 테스트로 검증한다.
// [한계] 실행 가능한 자동 생성 코드의 AST 수준 판별은 수행하지 않는다.

import Foundation

public enum ApprovalSlicePolicy {
    public static let recommendedMinModifiedFiles = 3
    public static let defaultMaxModifiedFiles = 5
    public static let defaultWorkName = "작업이름"
    public static let maxGeneratedFilesPerSlice = 10
    public static let maxMultiCommitHumanAggregateMultiplier = 4

    private static let generatedExactBasenames: Set<String> = [
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "cargo.lock",
        "go.sum",
        "package.resolved",
        "poetry.lock",
        "uv.lock",
        "gemfile.lock",
        "composer.lock",
    ]

    private static let generatedRawReportPrefixes: [String] = [
        "docs/reports/raw/",
        "docs/ops-reports/raw/",
    ]

    private static let nonExecutableReportExtensions: Set<String> = [
        "json", "csv", "tsv", "md", "txt",
    ]

    private static let boilerplateTagNames: Set<String> = [
        "wip", "skip ci", "ci skip", "draft", "feat", "fix", "chore", "docs", "test", "refactor", "ci", "build", "perf",
    ]

    private static let workTagRegex: NSRegularExpression? = {
        let pattern = #"(?:^|[\s:])(?<!\[)\[([^\[\]]{1,64})\](?!\])(?:\s*(?:\((\d{1,3})\s*/\s*(\d{1,3})\)|(\d{1,3})\s*/\s*(\d{1,3}))(?=$|[\s,:;\-\]]))?"#
        return try? NSRegularExpression(pattern: pattern, options: [])
    }()

    /// Classifies ONLY non-executable lockfiles and anchored non-executable raw report data separately from human-edited files.
    /// Generated files are NEVER hidden from approval listings; they are only badged `G` for budget calculation.
    public static func isGeneratedPath(_ relativePath: String) -> Bool {
        var normalized = relativePath.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while normalized.hasPrefix("./") {
            normalized = String(normalized.dropFirst(2))
        }
        guard !normalized.isEmpty else { return false }
        let basename = URL(fileURLWithPath: normalized).lastPathComponent
        if generatedExactBasenames.contains(basename) {
            return true
        }
        for prefix in generatedRawReportPrefixes where normalized.hasPrefix(prefix) {
            let fileExtension = URL(fileURLWithPath: normalized).pathExtension
            if nonExecutableReportExtensions.contains(fileExtension) {
                return true
            }
        }
        return false
    }

    /// Parses `[업무이름] (1/3)`, `[업무이름] 1/3`, or `[업무이름]` from a commit subject or branch description.
    /// Rejects code subscripts like `array[0]`, nested `[[work]]`, unbalanced `(1/2`, and truncated `1/1000`.
    /// When multiple brackets appear (e.g. `[feat] [prod-gate] (1/3)`), prefers the match carrying a valid `(k/N)` slice.
    public static func parseWorkSliceTag(from text: String) -> WorkSliceTag? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let regex = workTagRegex else { return nil }
        let nsText = trimmed as NSString
        let fullRange = NSRange(location: 0, length: nsText.length)
        let matches = regex.matches(in: trimmed, options: [], range: fullRange)
        guard !matches.isEmpty else { return nil }

        var firstSubstantiveFallback: WorkSliceTag?
        var firstBoilerplateFallback: WorkSliceTag?

        for match in matches {
            guard let candidate = parseCandidateWorkTag(from: match, nsText: nsText) else { continue }
            if candidate.stepIndex != nil && candidate.stepTotal != nil {
                return candidate
            }
            if boilerplateTagNames.contains(candidate.workName.lowercased()) {
                if firstBoilerplateFallback == nil { firstBoilerplateFallback = candidate }
            } else if firstSubstantiveFallback == nil {
                firstSubstantiveFallback = candidate
            }
        }
        return firstSubstantiveFallback ?? firstBoilerplateFallback
    }

    /// Evaluates a list of modified files (and optional per-commit history) against the 3~5 file compression budget.
    public static func evaluate(
        modifiedFiles: [String],
        commits: [SliceCommitInfo] = [],
        impacts: [BlastRadiusFileImpact] = [],
        explicitWorkName: String? = nil,
        maxModifiedFiles: Int = defaultMaxModifiedFiles
    ) -> WorkSliceSummary {
        let limit = max(1, maxModifiedFiles)
        let sortedUnique = Array(Set(modifiedFiles.filter { !$0.isEmpty })).sorted()
        let generatedFiles = sortedUnique.filter { isGeneratedPath($0) }
        let humanFiles = sortedUnique.filter { !isGeneratedPath($0) }

        let commitTags = commits.compactMap(\.workTag)
        var distinctWorkNames = orderedDistinctWorkNames(from: commitTags)
        let resolvedBadge = resolvePrimaryTagAndBadge(
            explicitWorkName: explicitWorkName,
            commitTags: commitTags,
            distinctWorkNames: &distinctWorkNames
        )

        let hasOversizedCommit = commits.contains(where: \.exceedsBudget)
        let aggregateCap = limit * maxMultiCommitHumanAggregateMultiplier
        let hasDuplicateSteps = containsDuplicateSteps(in: commitTags)

        let isCompactTaggedSeries = !commits.isEmpty
            && distinctWorkNames.count == 1
            && !hasDuplicateSteps
            && commits.allSatisfy { $0.workTag != nil && !$0.exceedsBudget }
            && humanFiles.count <= aggregateCap

        let exceedsBudget = hasOversizedCommit
            || distinctWorkNames.count > 1
            || (!isCompactTaggedSeries && humanFiles.count > limit)

        let suggestedSplits: [SplitSliceBucket]
        if exceedsBudget || explicitWorkName != nil {
            let workLabel = resolvedBadge.primaryTag?.workName ?? defaultWorkName
            suggestedSplits = suggestSplitPlan(
                modifiedFiles: sortedUnique,
                impacts: impacts,
                workName: workLabel,
                maxFilesPerSlice: limit
            )
        } else {
            suggestedSplits = []
        }

        return WorkSliceSummary(
            primaryWorkTag: resolvedBadge.primaryTag,
            distinctWorkNames: distinctWorkNames,
            aggregatedBadgeLabel: resolvedBadge.aggregatedBadge,
            commits: commits,
            humanModifiedFiles: humanFiles,
            generatedModifiedFiles: generatedFiles,
            maxModifiedFilesBudget: limit,
            exceedsBudget: exceedsBudget,
            suggestedSplits: suggestedSplits
        )
    }

    internal static func moduleClusterKey(for relativePath: String) -> String {
        var cleaned = relativePath
        while cleaned.hasPrefix("./") {
            cleaned = String(cleaned.dropFirst(2))
        }
        let parts = cleaned.split(separator: "/").map(String.init)
        if parts.count <= 1 { return "root" }
        if parts.count == 2 { return parts[0] }
        return "\(parts[0])/\(parts[1])"
    }

    private static func parseCandidateWorkTag(
        from match: NSTextCheckingResult,
        nsText: NSString
    ) -> WorkSliceTag? {
        guard match.range(at: 1).location != NSNotFound else { return nil }
        let rawName = nsText.substring(with: match.range(at: 1)).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawName.isEmpty, !rawName.allSatisfy(\.isNumber) else { return nil }

        let stepPair = extractStepPair(from: match, nsText: nsText)
        return WorkSliceTag(workName: rawName, stepIndex: stepPair?.index, stepTotal: stepPair?.total)
    }

    private static func extractStepPair(
        from match: NSTextCheckingResult,
        nsText: NSString
    ) -> (index: Int, total: Int)? {
        let parenIdxRange = match.range(at: 2)
        let parenTotRange = match.range(at: 3)
        if parenIdxRange.location != NSNotFound, parenTotRange.location != NSNotFound {
            return parseValidStepPair(
                indexString: nsText.substring(with: parenIdxRange),
                totalString: nsText.substring(with: parenTotRange)
            )
        }

        let bareIdxRange = match.range(at: 4)
        let bareTotRange = match.range(at: 5)
        guard bareIdxRange.location != NSNotFound, bareTotRange.location != NSNotFound else {
            return nil
        }
        let matchEnd = match.range.location + match.range.length
        if matchEnd < nsText.length {
            let tail = nsText.substring(from: matchEnd)
            if tail.hasPrefix("/") || tail.hasPrefix(")") {
                return nil
            }
        }
        return parseValidStepPair(
            indexString: nsText.substring(with: bareIdxRange),
            totalString: nsText.substring(with: bareTotRange)
        )
    }

    private static func parseValidStepPair(indexString: String, totalString: String) -> (index: Int, total: Int)? {
        guard let stepIndex = Int(indexString),
              let stepTotal = Int(totalString),
              stepIndex >= 1,
              stepTotal >= stepIndex
        else { return nil }
        return (stepIndex, stepTotal)
    }

    private static func orderedDistinctWorkNames(from tags: [WorkSliceTag]) -> [String] {
        var names: [String] = []
        var seen: Set<String> = []
        for tag in tags where seen.insert(tag.workName).inserted {
            names.append(tag.workName)
        }
        return names
    }

    private static func resolvePrimaryTagAndBadge(
        explicitWorkName: String?,
        commitTags: [WorkSliceTag],
        distinctWorkNames: inout [String]
    ) -> (primaryTag: WorkSliceTag?, aggregatedBadge: String?) {
        if let explicit = explicitWorkName?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            if distinctWorkNames.isEmpty {
                distinctWorkNames = [explicit]
            }
            return (WorkSliceTag(workName: explicit), "[\(explicit)]")
        }
        guard let latestTag = commitTags.last else {
            return (nil, nil)
        }
        if distinctWorkNames.count > 1 {
            return (latestTag, "[\(distinctWorkNames[0]) +\(distinctWorkNames.count - 1)]")
        }
        return (latestTag, formatAggregatedBadge(workName: latestTag.workName, tags: commitTags))
    }

    private static func containsDuplicateSteps(in commitTags: [WorkSliceTag]) -> Bool {
        var seenSteps: Set<String> = []
        for tag in commitTags {
            guard let stepIndex = tag.stepIndex, let stepTotal = tag.stepTotal else { continue }
            if !seenSteps.insert("\(stepIndex)/\(stepTotal)").inserted {
                return true
            }
        }
        return false
    }

    private static func formatAggregatedBadge(workName: String, tags: [WorkSliceTag]) -> String {
        let sameWorkTags = tags.filter { $0.workName == workName }
        let stepPairs = sameWorkTags.compactMap { tag -> (Int, Int)? in
            guard let stepIndex = tag.stepIndex, let stepTotal = tag.stepTotal, stepIndex >= 1, stepTotal >= stepIndex else {
                return nil
            }
            return (stepIndex, stepTotal)
        }
        guard !stepPairs.isEmpty else { return "[\(workName)]" }

        let distinctTotals = Set(stepPairs.map(\.1))
        guard distinctTotals.count == 1, let total = distinctTotals.first else {
            return sameWorkTags.last?.badgeLabel ?? "[\(workName)]"
        }
        let uniqueSteps = Array(Set(stepPairs.map(\.0))).sorted()
        if uniqueSteps.count == 1, let singleStep = uniqueSteps.first {
            return "[\(workName)] \(singleStep)/\(total)"
        }
        if let firstStep = uniqueSteps.first, let lastStep = uniqueSteps.last, lastStep - firstStep + 1 == uniqueSteps.count {
            return "[\(workName)] \(firstStep)~\(lastStep)/\(total)"
        }
        return "[\(workName)] \(uniqueSteps.map(String.init).joined(separator: ","))/\(total)"
    }
}
