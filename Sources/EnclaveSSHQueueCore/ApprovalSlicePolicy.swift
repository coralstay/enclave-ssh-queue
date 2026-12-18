// ---
// title: ApprovalSlicePolicy
// description: 3~5개 파일 폭발 반경 압축 정책, [업무이름] (k/N) 분할 커밋 태그 파싱, 자동 분할 계획 생성 순수 모듈
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 한 승인 단위에 파일이 10~40개씩 몰리면 리뷰어가 변경점을 확인하지 못하고 습관적으로 승인하게 된다.
//   사람이 30초 안에 100% 전수 검토할 수 있도록 기본 폭발 반경을 3~5개 파일로 압축하고, 큰 업무는
//   [업무이름] (k/N) 태그로 분할해 순차 승인할 수 있는 결정론적 규칙이 필요하다.
// [동작] 커밋 제목의 [업무이름] 및 (k/N) 번호를 파싱하고, 사람 편집 파일과 기계 생성물(락파일·원시 리포트)을
//   구분 집계(목록 생략은 0건)하며, 5개 초과 시 디렉터리·모듈 단위로 3~5파일 분할 계획([업무이름] 1/N..N/N)을 산출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift 단위 테스트 및 enclave-ssh-queue blast --plan-split으로 검증한다.
// [한계] 기계 생성물 판별은 잘 알려진 락파일·스냅샷 경로 패턴 기준이며, 분할 커밋이 중간 빌드 통과를 만족하는지는 테스트 실행으로 확인해야 한다.

import Foundation

public struct WorkSliceTag: Codable, Equatable, Sendable {
    public let workName: String
    public let stepIndex: Int?
    public let stepTotal: Int?

    public init(workName: String, stepIndex: Int? = nil, stepTotal: Int? = nil) {
        self.workName = workName
        self.stepIndex = stepIndex
        self.stepTotal = stepTotal
    }

    public var badgeLabel: String {
        if let idx = stepIndex, let total = stepTotal, idx > 0, total >= idx {
            return "[\(workName)] \(idx)/\(total)"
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
    public let commits: [SliceCommitInfo]
    public let humanModifiedFiles: [String]
    public let generatedModifiedFiles: [String]
    public let maxModifiedFilesBudget: Int
    public let exceedsBudget: Bool
    public let suggestedSplits: [SplitSliceBucket]

    public init(
        primaryWorkTag: WorkSliceTag? = nil,
        commits: [SliceCommitInfo] = [],
        humanModifiedFiles: [String] = [],
        generatedModifiedFiles: [String] = [],
        maxModifiedFilesBudget: Int = ApprovalSlicePolicy.defaultMaxModifiedFiles,
        exceedsBudget: Bool = false,
        suggestedSplits: [SplitSliceBucket] = []
    ) {
        self.primaryWorkTag = primaryWorkTag
        self.commits = commits
        self.humanModifiedFiles = humanModifiedFiles
        self.generatedModifiedFiles = generatedModifiedFiles
        self.maxModifiedFilesBudget = maxModifiedFilesBudget
        self.exceedsBudget = exceedsBudget
        self.suggestedSplits = suggestedSplits
    }

    public var oversizedCommits: [SliceCommitInfo] {
        commits.filter(\.exceedsBudget)
    }

    public var budgetGuidance: String? {
        guard exceedsBudget else { return nil }
        let name = primaryWorkTag?.workName ?? "업무이름"
        let slices = max(2, suggestedSplits.count)
        return "폭발 반경 압축 권고: 사람 수정 파일 \(humanModifiedFiles.count)개 > 상한 \(maxModifiedFilesBudget)개 — [\(name)] (1/\(slices))~(\(slices)/\(slices)) 분할 권장"
    }
}

public enum ApprovalSlicePolicy {
    public static let recommendedMinModifiedFiles = 3
    public static let defaultMaxModifiedFiles = 5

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

    private static let generatedPathNeedles: [String] = [
        "docs/reports/raw/",
        "docs/ops-reports/raw/",
        "/generated/",
        "/.generated/",
    ]

    private static let generatedSuffixes: [String] = [
        ".pb.go",
        ".pb.swift",
        ".generated.ts",
        ".generated.swift",
        ".generated.java",
    ]

    /// Classifies machine-generated lockfiles/raw snapshots separately from human-edited files.
    /// Generated files are NEVER hidden from approval listings; they are only badged separately for budget checks.
    public static func isGeneratedPath(_ relativePath: String) -> Bool {
        let normalized = relativePath.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return false }
        let basename = URL(fileURLWithPath: normalized).lastPathComponent
        if generatedExactBasenames.contains(basename) {
            return true
        }
        if generatedPathNeedles.contains(where: { normalized.contains($0) }) {
            return true
        }
        if generatedSuffixes.contains(where: { normalized.hasSuffix($0) }) {
            return true
        }
        return false
    }

    /// Parses `[업무이름]` and optional `(k/N)` or `k/N` slice markers from a commit subject or reason line.
    /// Examples:
    ///   - "feat(gov): [prod-approval-gate] (1/3) 훅 정책 변경" -> WorkSliceTag("prod-approval-gate", 1, 3)
    ///   - "[lock-lab] 2/4 4축 게이지 추가" -> WorkSliceTag("lock-lab", 2, 4)
    ///   - "[hotfix-auth] 토큰 만료 보정" -> WorkSliceTag("hotfix-auth", nil, nil)
    public static func parseWorkSliceTag(from text: String) -> WorkSliceTag? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // Pattern 1: [workName] followed optionally by (k/N) or k/N
        let pattern = #"\[([^\[\]\r\n]{1,64})\](?:\s*\(?(\d{1,3})\s*/\s*(\d{1,3})\)?)?"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
              match.numberOfRanges >= 2,
              let nameRange = Range(match.range(at: 1), in: trimmed)
        else { return nil }

        let rawName = String(trimmed[nameRange]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawName.isEmpty else { return nil }

        var stepIdx: Int?
        var stepTot: Int?
        if match.numberOfRanges >= 4,
           let r1 = Range(match.range(at: 2), in: trimmed),
           let r2 = Range(match.range(at: 3), in: trimmed),
           let idx = Int(trimmed[r1]),
           let tot = Int(trimmed[r2]),
           idx > 0,
           tot >= idx
        {
            stepIdx = idx
            stepTot = tot
        }
        return WorkSliceTag(workName: rawName, stepIndex: stepIdx, stepTotal: stepTot)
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

        let primaryTag: WorkSliceTag?
        if let explicit = explicitWorkName?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            primaryTag = WorkSliceTag(workName: explicit)
        } else {
            primaryTag = commits.compactMap(\.workTag).first
        }

        // If every commit in a multi-commit stack already stays within budget and carries a work tag,
        // flag only if an individual commit exceeds budget; otherwise check aggregate human modified files.
        let hasOversizedCommit = commits.contains(where: \.exceedsBudget)
        let allCommitsTaggedAndCompact = !commits.isEmpty
            && commits.allSatisfy { $0.workTag != nil && !$0.exceedsBudget }
        let exceeds = hasOversizedCommit || (!allCommitsTaggedAndCompact && human.count > limit)

        let splits: [SplitSliceBucket]
        if exceeds || explicitWorkName != nil {
            let workLabel = primaryTag?.workName ?? "작업이름"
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
            commits: commits,
            humanModifiedFiles: human,
            generatedModifiedFiles: generated,
            maxModifiedFilesBudget: limit,
            exceedsBudget: exceeds,
            suggestedSplits: splits
        )
    }

    /// Partitions modified files into deterministic 3~5 file reviewable slices grouped by top/second directory cluster.
    /// Every file in `modifiedFiles` appears in exactly one slice (zero dropped files).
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
            ? "작업이름"
            : workName.trimmingCharacters(in: .whitespacesAndNewlines)

        // Group by 2-segment module directory so closely coupled files land in the same slice.
        var grouped: [String: [String]] = [:]
        for path in uniqueFiles {
            let key = moduleClusterKey(for: path)
            grouped[key, default: []].append(path)
        }

        // Order clusters deterministically (generated-only cluster last).
        let orderedKeys = grouped.keys.sorted { lhs, rhs in
            let lGen = (grouped[lhs] ?? []).allSatisfy { isGeneratedPath($0) }
            let rGen = (grouped[rhs] ?? []).allSatisfy { isGeneratedPath($0) }
            if lGen != rGen { return !lGen }
            return lhs < rhs
        }

        // Pack small clusters together up to `limit` human files, and chunk oversized clusters into `limit`-sized slices.
        var rawBuckets: [(label: String, files: [String], humanCount: Int)] = []

        for key in orderedKeys {
            let files = (grouped[key] ?? []).sorted()
            var offset = 0
            while offset < files.count {
                var chunk: [String] = []
                var chunkHuman = 0
                while offset < files.count {
                    let candidate = files[offset]
                    let isGen = isGeneratedPath(candidate)
                    if !isGen && chunkHuman >= limit && !chunk.isEmpty {
                        break
                    }
                    chunk.append(candidate)
                    if !isGen { chunkHuman += 1 }
                    offset += 1
                    // Prevent unbounded generated-only bucket if a cluster has many generated files
                    if isGen && chunk.count >= max(limit * 2, 10) && chunkHuman == 0 {
                        break
                    }
                }

                // Try merging small chunks (<=2 human files) into previous bucket if combined human count <= limit
                if let lastIdx = rawBuckets.indices.last,
                   chunkHuman > 0,
                   rawBuckets[lastIdx].humanCount > 0,
                   rawBuckets[lastIdx].humanCount + chunkHuman <= limit
                {
                    let prev = rawBuckets[lastIdx]
                    let mergedLabel = prev.label == key ? prev.label : "\(prev.label) + \(key)"
                    rawBuckets[lastIdx] = (
                        label: mergedLabel,
                        files: prev.files + chunk,
                        humanCount: prev.humanCount + chunkHuman
                    )
                } else {
                    rawBuckets.append((label: key, files: chunk, humanCount: chunkHuman))
                }
            }
        }

        let total = rawBuckets.count
        return rawBuckets.enumerated().map { idx, bucket in
            SplitSliceBucket(
                workName: cleanWorkName,
                stepIndex: idx + 1,
                stepTotal: total,
                clusterLabel: bucket.label,
                files: bucket.files
            )
        }
    }

    private static func moduleClusterKey(for relativePath: String) -> String {
        let parts = relativePath.split(separator: "/").map(String.init)
        if parts.count <= 1 {
            return "root"
        }
        if parts.count == 2 {
            return parts[0]
        }
        return "\(parts[0])/\(parts[1])"
    }
}
