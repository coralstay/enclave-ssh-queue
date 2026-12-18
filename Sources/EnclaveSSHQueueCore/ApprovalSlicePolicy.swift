// ---
// title: ApprovalSlicePolicy
// description: 3~5개 파일 폭발 반경 압축 정책, [업무이름] (k/N) 태그 파싱 및 균등 분할 승인 계획 생성 순수 모듈
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 승인 게이트 1회당 수정 파일이 과도하면 검토자가 변경 의도를 파악하기 어렵고,
//   실행 가능한 소스 코드를 generated 경로로 위장하거나 가짜 다중 커밋 태그로 5파일 상한을 우회할 위험이 있다.
// [동작] 비실행 잠금파일·원시 데이터 리포트만 생성물로 분리하고, 경계·괄호 검증된 [업무이름] (k/N) 파싱과
//   다중 커밋 범위 배지([업무이름] 1~2/2), 균등 3~5파일 클러스터 분할 계획을 결정론적으로 생성한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 경계·우회 차단 단위 테스트로 검증한다.
// [한계] 디렉토리 군집 기반 정적 분할 제안이며, 실행 가능한 자동 생성 코드의 AST 수준 판별은 수행하지 않는다.

import Foundation

public struct WorkSliceTag: Codable, Equatable, Hashable, Sendable {
    public let workName: String
    public let stepIndex: Int?
    public let stepTotal: Int?

    public init(workName: String, stepIndex: Int? = nil, stepTotal: Int? = nil) {
        self.workName = workName
        self.stepIndex = stepIndex
        self.stepTotal = stepTotal
    }

    public var badgeLabel: String {
        if let idx = stepIndex, let tot = stepTotal, idx > 0, tot >= idx {
            return "[\(workName)] \(idx)/\(tot)"
        }
        return "[\(workName)]"
    }
}

public struct SliceCommitInfo: Codable, Equatable, Sendable {
    public let shortSHA: String
    public let subject: String
    public let workTag: WorkSliceTag?
    public let files: [String]
    public let humanFileCount: Int
    public let generatedFileCount: Int
    public let exceedsBudget: Bool

    public init(
        shortSHA: String,
        subject: String,
        workTag: WorkSliceTag?,
        files: [String],
        humanFileCount: Int,
        generatedFileCount: Int,
        exceedsBudget: Bool
    ) {
        self.shortSHA = shortSHA
        self.subject = subject
        self.workTag = workTag
        self.files = files
        self.humanFileCount = humanFileCount
        self.generatedFileCount = generatedFileCount
        self.exceedsBudget = exceedsBudget
    }
}

public struct SplitSliceBucket: Codable, Equatable, Sendable {
    public let workName: String
    public let stepIndex: Int
    public let stepTotal: Int
    public let clusterLabel: String
    public let files: [String]

    public init(
        workName: String,
        stepIndex: Int,
        stepTotal: Int,
        clusterLabel: String,
        files: [String]
    ) {
        self.workName = workName
        self.stepIndex = stepIndex
        self.stepTotal = stepTotal
        self.clusterLabel = clusterLabel
        self.files = files
    }

    public var tagPrefix: String {
        "[\(workName)] (\(stepIndex)/\(stepTotal))"
    }

    public var suggestedCommitSubject: String {
        "\(tagPrefix) \(clusterLabel) (\(files.count)개 파일)"
    }
}

public struct WorkSliceSummary: Codable, Equatable, Sendable {
    public let primaryWorkTag: WorkSliceTag?
    public let distinctWorkNames: [String]
    public let aggregatedBadgeLabel: String?
    public let commits: [SliceCommitInfo]
    public let humanModifiedFiles: [String]
    public let generatedModifiedFiles: [String]
    public let maxModifiedFilesBudget: Int
    public let exceedsBudget: Bool
    public let suggestedSplits: [SplitSliceBucket]

    public init(
        primaryWorkTag: WorkSliceTag? = nil,
        distinctWorkNames: [String] = [],
        aggregatedBadgeLabel: String? = nil,
        commits: [SliceCommitInfo] = [],
        humanModifiedFiles: [String] = [],
        generatedModifiedFiles: [String] = [],
        maxModifiedFilesBudget: Int = ApprovalSlicePolicy.defaultMaxModifiedFiles,
        exceedsBudget: Bool = false,
        suggestedSplits: [SplitSliceBucket] = []
    ) {
        self.primaryWorkTag = primaryWorkTag
        self.distinctWorkNames = distinctWorkNames
        self.aggregatedBadgeLabel = aggregatedBadgeLabel ?? primaryWorkTag?.badgeLabel
        self.commits = commits
        self.humanModifiedFiles = humanModifiedFiles
        self.generatedModifiedFiles = generatedModifiedFiles
        self.maxModifiedFilesBudget = maxModifiedFilesBudget
        self.exceedsBudget = exceedsBudget
        self.suggestedSplits = suggestedSplits
    }

    private enum CodingKeys: String, CodingKey {
        case primaryWorkTag
        case distinctWorkNames
        case aggregatedBadgeLabel
        case commits
        case humanModifiedFiles
        case generatedModifiedFiles
        case maxModifiedFilesBudget
        case exceedsBudget
        case suggestedSplits
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let primary = try c.decodeIfPresent(WorkSliceTag.self, forKey: .primaryWorkTag)
        self.primaryWorkTag = primary
        self.distinctWorkNames = try c.decodeIfPresent([String].self, forKey: .distinctWorkNames) ?? (primary.map { [$0.workName] } ?? [])
        self.aggregatedBadgeLabel = try c.decodeIfPresent(String.self, forKey: .aggregatedBadgeLabel) ?? primary?.badgeLabel
        self.commits = try c.decodeIfPresent([SliceCommitInfo].self, forKey: .commits) ?? []
        self.humanModifiedFiles = try c.decodeIfPresent([String].self, forKey: .humanModifiedFiles) ?? []
        self.generatedModifiedFiles = try c.decodeIfPresent([String].self, forKey: .generatedModifiedFiles) ?? []
        self.maxModifiedFilesBudget = try c.decodeIfPresent(Int.self, forKey: .maxModifiedFilesBudget) ?? ApprovalSlicePolicy.defaultMaxModifiedFiles
        self.exceedsBudget = try c.decodeIfPresent(Bool.self, forKey: .exceedsBudget) ?? false
        self.suggestedSplits = try c.decodeIfPresent([SplitSliceBucket].self, forKey: .suggestedSplits) ?? []
    }

    public var hasMixedWorkNames: Bool {
        distinctWorkNames.count > 1
    }

    public var oversizedCommits: [SliceCommitInfo] {
        commits.filter(\.exceedsBudget)
    }

    public var budgetGuidance: String? {
        if hasMixedWorkNames {
            let names = distinctWorkNames.joined(separator: ", ")
            return "서로 다른 업무 태그(\(names))가 한 푸시에 혼재되어 있습니다 — 업무별로 승인 게이트를 분리하세요."
        }
        guard exceedsBudget else { return nil }
        let name = primaryWorkTag?.workName ?? ApprovalSlicePolicy.defaultWorkName
        let slices = max(2, suggestedSplits.count)
        return "폭발 반경 압축 권고: 사람 수정 파일 \(humanModifiedFiles.count)개 > 상한 \(maxModifiedFilesBudget)개 — [\(name)] (1/\(slices))~(\(slices)/\(slices)) 분할 권장"
    }
}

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

    /// Anchored non-executable raw report prefixes. Executable source files (`.swift`, `.ts`, `.py`, `.go`, `.java`, `.sh`)
    /// are NEVER exempted from the 5-file human review budget even inside generated directories.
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

    // Compiled once: requires left boundary (^, whitespace, or ':') and rejects nested brackets (`[[...]]`).
    // Matches balanced optional step: either `(k/N)` or `k/N` bounded on the right (no `1/1000` truncation or `1/2/3`).
    private static let workTagRegex: NSRegularExpression = {
        let pattern = #"(?:^|[\s:])(?<!\[)\[([^\[\]]{1,64})\](?!\])(?:\s*(?:\((\d{1,3})\s*/\s*(\d{1,3})\)|(\d{1,3})\s*/\s*(\d{1,3}))(?=$|[\s,:;\-\]]))?"#
        return try! NSRegularExpression(pattern: pattern, options: [])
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
            let ext = URL(fileURLWithPath: normalized).pathExtension
            if nonExecutableReportExtensions.contains(ext) {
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
        guard !trimmed.isEmpty else { return nil }
        let nsText = trimmed as NSString
        let fullRange = NSRange(location: 0, length: nsText.length)
        let matches = workTagRegex.matches(in: trimmed, options: [], range: fullRange)
        guard !matches.isEmpty else { return nil }

        var firstSubstantiveFallback: WorkSliceTag?
        var firstBoilerplateFallback: WorkSliceTag?

        for match in matches {
            guard match.range(at: 1).location != NSNotFound else { continue }
            let rawName = nsText.substring(with: match.range(at: 1)).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !rawName.isEmpty else { continue }
            // Reject pure numeric indices like `[0]` or `[42]`.
            if rawName.allSatisfy(\.isNumber) { continue }

            // Check that immediately following text isn't a broken partial paren like `(1/2` or `1/2)` or `1/1000` or `1/2/3`.
            let parenIdxRange = match.range(at: 2)
            let parenTotRange = match.range(at: 3)
            let bareIdxRange = match.range(at: 4)
            let bareTotRange = match.range(at: 5)

            var stepIdx: Int?
            var stepTot: Int?

            if parenIdxRange.location != NSNotFound, parenTotRange.location != NSNotFound {
                if let idx = Int(nsText.substring(with: parenIdxRange)),
                   let tot = Int(nsText.substring(with: parenTotRange)),
                   idx >= 1, tot >= idx
                {
                    stepIdx = idx
                    stepTot = tot
                }
            } else if bareIdxRange.location != NSNotFound, bareTotRange.location != NSNotFound {
                // Verify not followed by `/digit` (e.g. `1/2/3`) or `)` (unbalanced `1/2)`).
                let matchEnd = match.range.location + match.range.length
                var validBare = true
                if matchEnd < nsText.length {
                    let tail = nsText.substring(from: matchEnd)
                    if tail.hasPrefix("/") || tail.hasPrefix(")") {
                        validBare = false
                    }
                }
                if validBare,
                   let idx = Int(nsText.substring(with: bareIdxRange)),
                   let tot = Int(nsText.substring(with: bareTotRange)),
                   idx >= 1, tot >= idx
                {
                    stepIdx = idx
                    stepTot = tot
                }
            }

            let candidate = WorkSliceTag(workName: rawName, stepIndex: stepIdx, stepTotal: stepTot)
            if stepIdx != nil, stepTot != nil {
                return candidate
            }
            if boilerplateTagNames.contains(rawName.lowercased()) {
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
        let generated = sortedUnique.filter { isGeneratedPath($0) }
        let human = sortedUnique.filter { !isGeneratedPath($0) }

        // Preserve insertion order for distinct work names seen across commits.
        var distinctWorkNames: [String] = []
        var seenWork: Set<String> = []
        let commitTags = commits.compactMap(\.workTag)
        for tag in commitTags {
            if seenWork.insert(tag.workName).inserted {
                distinctWorkNames.append(tag.workName)
            }
        }

        let primaryTag: WorkSliceTag?
        let aggregatedBadge: String?
        if let explicit = explicitWorkName?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            primaryTag = WorkSliceTag(workName: explicit)
            aggregatedBadge = "[\(explicit)]"
            if distinctWorkNames.isEmpty {
                distinctWorkNames = [explicit]
            }
        } else if let latestTag = commitTags.last {
            primaryTag = latestTag
            if distinctWorkNames.count > 1 {
                aggregatedBadge = "[\(distinctWorkNames[0]) +\(distinctWorkNames.count - 1)]"
            } else {
                aggregatedBadge = formatAggregatedBadge(workName: latestTag.workName, tags: commitTags)
            }
        } else {
            primaryTag = nil
            aggregatedBadge = nil
        }

        // Multi-commit stack exemption requires:
        // 1) Every commit carries a work tag and stays within the per-commit budget,
        // 2) All commits belong to a SINGLE work name (no mixed unrelated work bundles),
        // 3) No duplicate step index within the same stepTotal,
        // 4) Aggregate human files stays within a sane push ceiling (limit * 4).
        let hasOversizedCommit = commits.contains(where: \.exceedsBudget)
        let aggregateCap = limit * maxMultiCommitHumanAggregateMultiplier
        var seenSteps: Set<String> = []
        var hasDuplicateSteps = false
        for tag in commitTags {
            if let idx = tag.stepIndex, let tot = tag.stepTotal {
                let key = "\(idx)/\(tot)"
                if !seenSteps.insert(key).inserted {
                    hasDuplicateSteps = true
                }
            }
        }

        let allCommitsTaggedAndCompact = !commits.isEmpty
            && distinctWorkNames.count == 1
            && !hasDuplicateSteps
            && commits.allSatisfy { $0.workTag != nil && !$0.exceedsBudget }
            && human.count <= aggregateCap

        let exceeds = hasOversizedCommit
            || distinctWorkNames.count > 1
            || (!allCommitsTaggedAndCompact && human.count > limit)

        let splits: [SplitSliceBucket]
        if exceeds || explicitWorkName != nil {
            let workLabel = primaryTag?.workName ?? defaultWorkName
            splits = suggestSplitPlan(
                modifiedFiles: sortedUnique,
                impacts: impacts,
                workName: workLabel,
                maxFilesPerSlice: limit
            )
        } else {
            splits = []
        }

        return WorkSliceSummary(
            primaryWorkTag: primaryTag,
            distinctWorkNames: distinctWorkNames,
            aggregatedBadgeLabel: aggregatedBadge,
            commits: commits,
            humanModifiedFiles: human,
            generatedModifiedFiles: generated,
            maxModifiedFilesBudget: limit,
            exceedsBudget: exceeds,
            suggestedSplits: splits
        )
    }

    private static func formatAggregatedBadge(workName: String, tags: [WorkSliceTag]) -> String {
        let sameWork = tags.filter { $0.workName == workName }
        let withSteps = sameWork.compactMap { tag -> (Int, Int)? in
            guard let idx = tag.stepIndex, let tot = tag.stepTotal, idx >= 1, tot >= idx else { return nil }
            return (idx, tot)
        }
        guard !withSteps.isEmpty else {
            return "[\(workName)]"
        }
        let totals = Set(withSteps.map(\.1))
        guard totals.count == 1, let total = totals.first else {
            return sameWork.last?.badgeLabel ?? "[\(workName)]"
        }
        let uniqueSteps = Array(Set(withSteps.map(\.0))).sorted()
        if uniqueSteps.count == 1, let only = uniqueSteps.first {
            return "[\(workName)] \(only)/\(total)"
        }
        if let first = uniqueSteps.first, let last = uniqueSteps.last, last - first + 1 == uniqueSteps.count {
            return "[\(workName)] \(first)~\(last)/\(total)"
        }
        let joined = uniqueSteps.map(String.init).joined(separator: ",")
        return "[\(workName)] \(joined)/\(total)"
    }

    /// Partitions modified files into deterministic, balanced 3~5 file reviewable slices grouped by directory cluster.
    /// Guarantees: (1) 6 -> 3+3, 7 -> 4+3, 11 -> 4+4+3 balanced splitting; (2) tiny interleaved 1~2 file clusters pack
    /// cleanly together; (3) generated files are capped per bucket; (4) every file appears in exactly one slice.
    public static func suggestSplitPlan(
        modifiedFiles: [String],
        impacts: [BlastRadiusFileImpact] = [],
        workName: String,
        maxFilesPerSlice: Int = defaultMaxModifiedFiles
    ) -> [SplitSliceBucket] {
        let limit = max(1, maxFilesPerSlice)
        let uniqueFiles = Array(Set(modifiedFiles.filter { !$0.isEmpty })).sorted()
        guard !uniqueFiles.isEmpty else { return [] }

        let cleanWorkName = workName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultWorkName
            : workName.trimmingCharacters(in: .whitespacesAndNewlines)

        let humanFiles = uniqueFiles.filter { !isGeneratedPath($0) }
        let generatedFiles = uniqueFiles.filter { isGeneratedPath($0) }

        // 1. Group human files by deterministic directory cluster and split oversized clusters evenly (`6 -> 3+3`, `7 -> 4+3`).
        var groupedHuman: [String: [String]] = [:]
        for file in humanFiles {
            groupedHuman[moduleClusterKey(for: file), default: []].append(file)
        }

        var standalone: [ClusterBucket] = []
        var smallClusters: [ClusterBucket] = []
        let minTarget = min(recommendedMinModifiedFiles, limit)

        for key in groupedHuman.keys.sorted() {
            let files = (groupedHuman[key] ?? []).sorted()
            guard !files.isEmpty else { continue }
            if files.count <= limit {
                let bucket = ClusterBucket(label: key, files: files, humanCount: files.count)
                if files.count >= minTarget {
                    standalone.append(bucket)
                } else {
                    smallClusters.append(bucket)
                }
            } else {
                let numChunks = (files.count + limit - 1) / limit
                let baseSize = files.count / numChunks
                let remainder = files.count % numChunks
                var cursor = 0
                for idx in 0..<numChunks {
                    let size = baseSize + (idx < remainder ? 1 : 0)
                    let slice = Array(files[cursor..<(cursor + size)])
                    cursor += size
                    let bucket = ClusterBucket(label: key, files: slice, humanCount: slice.count)
                    if slice.count >= minTarget {
                        standalone.append(bucket)
                    } else {
                        smallClusters.append(bucket)
                    }
                }
            }
        }

        // 2. Pack small 1~2 file clusters deterministically into balanced buckets (avoiding stranded 1-file slices).
        var rawBuckets = standalone
        let totalSmall = smallClusters.reduce(0) { $0 + $1.humanCount }
        if totalSmall > 0 {
            if totalSmall < minTarget,
               let targetIdx = bestMergeIndex(for: smallClusters, into: rawBuckets, limit: limit)
            {
                for sc in smallClusters {
                    rawBuckets[targetIdx].files.append(contentsOf: sc.files)
                    rawBuckets[targetIdx].humanCount += sc.humanCount
                    if !rawBuckets[targetIdx].label.contains(sc.label) {
                        rawBuckets[targetIdx].label += " + \(sc.label)"
                    }
                }
                rawBuckets[targetIdx].files.sort()
            } else {
                let numSmallBuckets = (totalSmall + limit - 1) / limit
                let baseTarget = totalSmall / numSmallBuckets
                let remainder = totalSmall % numSmallBuckets
                var packed: [ClusterBucket] = []
                var currentFiles: [String] = []
                var currentLabels: [String] = []
                var bucketIndex = 0

                func targetForCurrent() -> Int {
                    min(limit, baseTarget + (bucketIndex < remainder ? 1 : 0))
                }

                func flushPacked() {
                    guard !currentFiles.isEmpty else { return }
                    let label = currentLabels.joined(separator: " + ")
                    packed.append(ClusterBucket(label: label, files: currentFiles.sorted(), humanCount: currentFiles.count))
                    currentFiles = []
                    currentLabels = []
                    bucketIndex += 1
                }

                for sc in smallClusters {
                    for f in sc.files {
                        if !currentFiles.isEmpty && currentFiles.count >= targetForCurrent() && bucketIndex < numSmallBuckets - 1 {
                            flushPacked()
                        }
                        currentFiles.append(f)
                        if !currentLabels.contains(sc.label) {
                            currentLabels.append(sc.label)
                        }
                    }
                }
                flushPacked()
                rawBuckets.append(contentsOf: packed)
            }
        }

        // 3. Attach at most 2 generated files to matching directory buckets; otherwise emit capped generated-only slices.
        if !generatedFiles.isEmpty {
            if generatedFiles.count <= 2 && !rawBuckets.isEmpty {
                var remainingGen: [String] = []
                for gen in generatedFiles {
                    let topDir = gen.split(separator: "/").first.map(String.init) ?? ""
                    if let idx = rawBuckets.firstIndex(where: { !topDir.isEmpty && $0.label.hasPrefix(topDir) }) {
                        rawBuckets[idx].files.append(gen)
                        rawBuckets[idx].files.sort()
                    } else {
                        remainingGen.append(gen)
                    }
                }
                if !remainingGen.isEmpty {
                    rawBuckets[rawBuckets.count - 1].files.append(contentsOf: remainingGen)
                    rawBuckets[rawBuckets.count - 1].files.sort()
                }
            } else {
                var idx = 0
                while idx < generatedFiles.count {
                    let end = min(generatedFiles.count, idx + maxGeneratedFilesPerSlice)
                    let chunk = Array(generatedFiles[idx..<end])
                    rawBuckets.append(ClusterBucket(label: "generated", files: chunk, humanCount: 0))
                    idx = end
                }
            }
        }

        // Preserve deterministic ordering (human buckets sorted by label, generated-only last).
        let ordered = rawBuckets.sorted { lhs, rhs in
            if (lhs.humanCount == 0) != (rhs.humanCount == 0) {
                return lhs.humanCount > rhs.humanCount
            }
            if lhs.label != rhs.label {
                return lhs.label < rhs.label
            }
            return (lhs.files.first ?? "") < (rhs.files.first ?? "")
        }

        let total = ordered.count
        return ordered.enumerated().map { idx, bucket in
            SplitSliceBucket(
                workName: cleanWorkName,
                stepIndex: idx + 1,
                stepTotal: total,
                clusterLabel: bucket.label,
                files: bucket.files
            )
        }
    }

    private struct ClusterBucket {
        var label: String
        var files: [String]
        var humanCount: Int
    }

    private static func bestMergeIndex(
        for smallClusters: [ClusterBucket],
        into buckets: [ClusterBucket],
        limit: Int
    ) -> Int? {
        let totalSmall = smallClusters.reduce(0) { $0 + $1.humanCount }
        let smallPrefixes = Set(smallClusters.compactMap { $0.label.split(separator: "/").first.map(String.init) })
        var bestIdx: Int?
        var bestScore = -1
        for (idx, bucket) in buckets.enumerated() where bucket.humanCount + totalSmall <= limit {
            let bucketTop = bucket.label.split(separator: "/").first.map(String.init) ?? ""
            let prefixBonus = smallPrefixes.contains(bucketTop) ? 100 : 0
            // Prefer matching top directory, then smallest current bucket so sizes stay balanced.
            let score = prefixBonus + (limit - bucket.humanCount)
            if score > bestScore {
                bestScore = score
                bestIdx = idx
            }
        }
        return bestIdx
    }

    static func moduleClusterKey(for relativePath: String) -> String {
        var clean = relativePath
        while clean.hasPrefix("./") {
            clean = String(clean.dropFirst(2))
        }
        let parts = clean.split(separator: "/").map(String.init)
        if parts.count <= 1 {
            return "root"
        }
        if parts.count == 2 {
            return parts[0]
        }
        return "\(parts[0])/\(parts[1])"
    }
}
