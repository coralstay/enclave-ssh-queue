// ---
// title: BlastRadiusModels
// description: 1-depth 폭발 반경 보고서·파일 영향·민감 경로 분류·분석 범위 데이터 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] BlastRadiusAnalyzer의 분석 결과 계약(변경 유형·참조 목록·보고서·민감 경로 태그·요약 문자열)을
//   Git 실행 및 심볼 역추적 엔진과 분리해 데이터 스키마 가독성을 높인다.
// [동작] Codable·Sendable 보고서 타입과 3~5파일 슬라이스 판정, 결정론적 민감 경로 분류 프로퍼티를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 폭발 반경·민감 경로·슬라이스 정책 테스트로 검증한다.
// [한계] 정적 경로 규칙으로 민감 범주를 분류하며 실제 분석 실행은 BlastRadiusAnalyzer가 담당한다.

import Foundation

public enum FileChangeKind: String, Codable, Equatable, Sendable {
    case added = "A"
    case modified = "M"
    case deleted = "D"
    case renamed = "R"
    case unknown = "?"
}

public struct BlastRadiusReference: Codable, Equatable, Sendable {
    public let file: String
    public let matchedSymbols: [String]

    public init(file: String, matchedSymbols: [String]) {
        self.file = file
        self.matchedSymbols = matchedSymbols
    }
}

public struct BlastRadiusFileImpact: Codable, Equatable, Sendable {
    public let modifiedFile: String
    public let changeKind: FileChangeKind
    public let oldPath: String?
    public let modifiedSymbols: [String]
    public let referencedBy: [String]
    public let references: [BlastRadiusReference]

    public init(
        modifiedFile: String,
        changeKind: FileChangeKind = .modified,
        oldPath: String? = nil,
        modifiedSymbols: [String] = [],
        referencedBy: [String] = [],
        references: [BlastRadiusReference] = []
    ) {
        self.modifiedFile = modifiedFile
        self.changeKind = changeKind
        self.oldPath = oldPath
        self.modifiedSymbols = modifiedSymbols
        self.referencedBy = referencedBy
        self.references = references
    }

    private enum CodingKeys: String, CodingKey {
        case modifiedFile
        case changeKind
        case oldPath
        case modifiedSymbols
        case referencedBy
        case references
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.modifiedFile = try container.decode(String.self, forKey: .modifiedFile)
        self.changeKind = try container.decodeIfPresent(FileChangeKind.self, forKey: .changeKind) ?? .modified
        self.oldPath = try container.decodeIfPresent(String.self, forKey: .oldPath)
        self.modifiedSymbols = try container.decodeIfPresent([String].self, forKey: .modifiedSymbols) ?? []
        self.referencedBy = try container.decodeIfPresent([String].self, forKey: .referencedBy) ?? []
        self.references = try container.decodeIfPresent([BlastRadiusReference].self, forKey: .references) ?? []
    }
}

public struct BlastRadiusReport: Codable, Equatable, Sendable {
    public let repoRoot: String
    public let scopeLabel: String
    public let baseRef: String
    public let headRef: String
    public let modifiedFiles: [String]
    public let modifiedSymbols: [String]
    public let referencingFiles: [String]
    public let impacts: [BlastRadiusFileImpact]
    public let workSlice: WorkSliceSummary
    public let truncated: Bool

    public init(
        repoRoot: String = "",
        scopeLabel: String = "",
        baseRef: String = "",
        headRef: String = "",
        modifiedFiles: [String] = [],
        modifiedSymbols: [String] = [],
        referencingFiles: [String] = [],
        impacts: [BlastRadiusFileImpact] = [],
        workSlice: WorkSliceSummary? = nil,
        truncated: Bool = false
    ) {
        self.repoRoot = repoRoot
        self.scopeLabel = scopeLabel
        self.baseRef = baseRef
        self.headRef = headRef
        self.modifiedFiles = modifiedFiles
        self.modifiedSymbols = modifiedSymbols
        self.referencingFiles = referencingFiles
        self.impacts = impacts
        self.workSlice = workSlice ?? ApprovalSlicePolicy.evaluate(
            modifiedFiles: modifiedFiles,
            impacts: impacts,
            maxModifiedFiles: BlastRadiusReport.defaultLargeModifiedFileThreshold
        )
        self.truncated = truncated
    }

    private enum CodingKeys: String, CodingKey {
        case repoRoot
        case scopeLabel
        case baseRef
        case headRef
        case modifiedFiles
        case modifiedSymbols
        case referencingFiles
        case impacts
        case workSlice
        case truncated
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.repoRoot = try container.decodeIfPresent(String.self, forKey: .repoRoot) ?? ""
        self.scopeLabel = try container.decodeIfPresent(String.self, forKey: .scopeLabel) ?? ""
        self.baseRef = try container.decodeIfPresent(String.self, forKey: .baseRef) ?? ""
        self.headRef = try container.decodeIfPresent(String.self, forKey: .headRef) ?? ""
        let decodedModifiedFiles = try container.decodeIfPresent([String].self, forKey: .modifiedFiles) ?? []
        self.modifiedFiles = decodedModifiedFiles
        self.modifiedSymbols = try container.decodeIfPresent([String].self, forKey: .modifiedSymbols) ?? []
        self.referencingFiles = try container.decodeIfPresent([String].self, forKey: .referencingFiles) ?? []
        let decodedImpacts = try container.decodeIfPresent([BlastRadiusFileImpact].self, forKey: .impacts) ?? []
        self.impacts = decodedImpacts
        self.workSlice = try container.decodeIfPresent(WorkSliceSummary.self, forKey: .workSlice)
            ?? ApprovalSlicePolicy.evaluate(
                modifiedFiles: decodedModifiedFiles,
                impacts: decodedImpacts,
                maxModifiedFiles: BlastRadiusReport.defaultLargeModifiedFileThreshold
            )
        self.truncated = try container.decodeIfPresent(Bool.self, forKey: .truncated) ?? false
    }

    public static let defaultLargeModifiedFileThreshold = ApprovalSlicePolicy.defaultMaxModifiedFiles
    public static let defaultLargeReferencingFileThreshold = 15

    public var isEmpty: Bool {
        modifiedFiles.isEmpty
    }

    public var totalAffectedCount: Int {
        Set(modifiedFiles).union(referencingFiles).count
    }

    public var workTagBadge: String? {
        workSlice.aggregatedBadgeLabel ?? workSlice.primaryWorkTag?.badgeLabel
    }

    /// 3~5 file compression budget check (counts human-edited files separately from non-executable lockfiles/raw reports).
    public func isLargeChange(
        maxModifiedFiles: Int = BlastRadiusReport.defaultLargeModifiedFileThreshold,
        maxReferencingFiles: Int = BlastRadiusReport.defaultLargeReferencingFileThreshold
    ) -> Bool {
        guard !modifiedFiles.isEmpty else { return false }
        let isSliceUnpopulated = workSlice.humanModifiedFiles.isEmpty && workSlice.generatedModifiedFiles.isEmpty
        let effectiveHumanCount = isSliceUnpopulated ? modifiedFiles.count : workSlice.humanModifiedFiles.count

        let fileLimit = max(0, maxModifiedFiles)
        let referenceLimit = max(0, maxReferencingFiles)

        let hasOversizedCommit = workSlice.commits.contains { $0.humanFileCount > fileLimit }
        let hasMixedWorks = workSlice.hasMixedWorkNames
        let aggregateHumanCap = max(1, fileLimit) * ApprovalSlicePolicy.maxMultiCommitHumanAggregateMultiplier
        let hasDuplicateStepTag = containsDuplicateStepTags(workSlice.commits)

        let isCompactTaggedSeries = !workSlice.commits.isEmpty
            && !hasMixedWorks
            && !hasDuplicateStepTag
            && workSlice.commits.allSatisfy { $0.workTag != nil && $0.humanFileCount <= fileLimit }
            && effectiveHumanCount <= aggregateHumanCap

        let filesExceeded = hasOversizedCommit || hasMixedWorks || (!isCompactTaggedSeries && effectiveHumanCount > fileLimit)
        return filesExceeded || referencingFiles.count > referenceLimit
    }

    public var warningLabel: String? {
        guard isLargeChange() else { return nil }
        return "대규모 변경 주의 (수정 \(modifiedFiles.count) · 사람 \(workSlice.humanModifiedFiles.count)/\(BlastRadiusReport.defaultLargeModifiedFileThreshold) · 1-depth \(referencingFiles.count))"
    }

    /// Compact label embedded directly inside the approval button (e.g., "[업무] 1~2/2 · 수정 4 · 함수 3 · 1-depth 2").
    public var buttonBadge: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let tagPrefix = workTagBadge.map { "\($0) · " } ?? ""
        if !modifiedSymbols.isEmpty {
            return "\(tagPrefix)수정 \(modifiedFiles.count) · 함수 \(modifiedSymbols.count) · 1-depth \(referencingFiles.count)"
        }
        return "\(tagPrefix)수정 \(modifiedFiles.count) · 1-depth \(referencingFiles.count)"
    }

    /// Deterministic risk categories derived strictly from immutable modified file paths (zero LLM).
    public var sensitivePathCategories: [String] {
        guard !modifiedFiles.isEmpty else { return [] }
        var hasSecurity = false
        var hasCI = false
        var hasInfra = false
        var hasDatabase = false
        var hasBuildDependency = false

        for rawPath in modifiedFiles {
            let normalizedPath = rawPath.lowercased()
            let fileName = URL(fileURLWithPath: normalizedPath).lastPathComponent
            hasCI = hasCI || Self.isContinuousIntegrationPath(normalizedPath)
            hasSecurity = hasSecurity || Self.isSecurityPath(normalizedPath, fileName: fileName)
            hasInfra = hasInfra || Self.isInfrastructurePath(normalizedPath, fileName: fileName)
            hasDatabase = hasDatabase || Self.isDatabasePath(normalizedPath, fileName: fileName)
            hasBuildDependency = hasBuildDependency || Self.isBuildDependencyFile(fileName)
        }

        var categories: [String] = []
        if hasSecurity { categories.append("보안·인증") }
        if hasCI { categories.append("CI") }
        if hasInfra { categories.append("인프라") }
        if hasDatabase { categories.append("DB·SQL") }
        if hasBuildDependency { categories.append("빌드·의존성") }
        return categories
    }

    /// Concise deterministic scope tag embedded inside the 1-line Git approval summary.
    public var compactScopeSummary: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let truncationSuffix = truncated ? "+" : ""
        var summaryParts: [String] = ["수정 \(modifiedFiles.count)개"]
        if !referencingFiles.isEmpty {
            summaryParts.append("1-depth \(referencingFiles.count)\(truncationSuffix)개")
        }
        let sensitiveCategories = sensitivePathCategories
        if !sensitiveCategories.isEmpty {
            summaryParts.append("[민감: \(sensitiveCategories.joined(separator: "·"))]")
        }
        return summaryParts.joined(separator: " · ")
    }

    /// Concise 1-line summary for outbox cards, pending-summary.md, and CLI output.
    public var summaryLine: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let truncationSuffix = truncated ? "+" : ""
        let tagPart = workTagBadge.map { "\($0) " } ?? ""
        let scopePart = scopeLabel.isEmpty ? "" : "[\(scopeLabel)] "
        let symbolPart = modifiedSymbols.isEmpty ? "" : "(함수 \(modifiedSymbols.count)개)"
        return "\(tagPart)\(scopePart)수정 \(modifiedFiles.count)개\(symbolPart) → 1-depth 참조 \(referencingFiles.count)\(truncationSuffix)개 (총 \(totalAffectedCount)\(truncationSuffix)개)"
    }

    private func containsDuplicateStepTags(_ commits: [SliceCommitInfo]) -> Bool {
        var seenSteps: Set<String> = []
        for commit in commits {
            guard let tag = commit.workTag, let stepIndex = tag.stepIndex, let stepTotal = tag.stepTotal else {
                continue
            }
            if !seenSteps.insert("\(stepIndex)/\(stepTotal)").inserted {
                return true
            }
        }
        return false
    }

    private static func isContinuousIntegrationPath(_ normalizedPath: String) -> Bool {
        normalizedPath.hasPrefix(".github/workflows/")
            || normalizedPath.contains("/.github/workflows/")
            || normalizedPath.hasPrefix("rulesets/")
            || normalizedPath.contains("/rulesets/")
    }

    private static func isSecurityPath(_ normalizedPath: String, fileName: String) -> Bool {
        normalizedPath.contains("security")
            || normalizedPath.contains("auth")
            || normalizedPath.contains("rls")
            || normalizedPath.contains("secret")
            || fileName == ".env"
            || fileName.hasPrefix(".env.")
            || fileName.hasSuffix(".entitlements")
            || fileName.hasSuffix(".pem")
            || fileName.hasSuffix(".key")
    }

    private static func isInfrastructurePath(_ normalizedPath: String, fileName: String) -> Bool {
        normalizedPath.hasPrefix("infra/")
            || normalizedPath.contains("/infra/")
            || normalizedPath.contains("terraform")
            || fileName.hasSuffix(".tf")
            || fileName.hasSuffix(".tfvars")
            || normalizedPath.hasPrefix("helm/")
            || normalizedPath.contains("/helm/")
            || normalizedPath.hasPrefix("k8s/")
            || normalizedPath.contains("/k8s/")
            || fileName == "dockerfile"
            || fileName.hasPrefix("dockerfile.")
            || fileName.hasPrefix("docker-compose")
    }

    private static func isDatabasePath(_ normalizedPath: String, fileName: String) -> Bool {
        fileName.hasSuffix(".sql")
            || normalizedPath.contains("migration")
            || normalizedPath.contains("alembic")
            || normalizedPath.contains("flyway")
    }

    private static func isBuildDependencyFile(_ fileName: String) -> Bool {
        let buildFileNames: Set<String> = [
            "package.swift", "package.json", "package-lock.json", "pyproject.toml",
            "build.gradle", "build.gradle.kts", "pom.xml", "makefile", ".tool-versions",
        ]
        return buildFileNames.contains(fileName)
    }
}

public enum BlastScope: String, Sendable {
    case auto
    case staged
    case unpushed
    case head
}

public struct ResolvedBlastScope: Equatable, Sendable {
    public let repoRoot: String
    public let scopeLabel: String
    public let baseRef: String
    public let headRef: String
    public let renameOldPaths: [String: String]
    public let changeKinds: [String: FileChangeKind]

    public init(
        repoRoot: String,
        scopeLabel: String,
        baseRef: String,
        headRef: String,
        renameOldPaths: [String: String] = [:],
        changeKinds: [String: FileChangeKind] = [:]
    ) {
        self.repoRoot = repoRoot
        self.scopeLabel = scopeLabel
        self.baseRef = baseRef
        self.headRef = headRef
        self.renameOldPaths = renameOldPaths
        self.changeKinds = changeKinds
    }
}
