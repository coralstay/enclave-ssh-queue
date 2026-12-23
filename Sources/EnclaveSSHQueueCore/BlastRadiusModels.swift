// ---
// title: BlastRadiusModels
// description: 3계층 하이브리드 폭발 반경 보고서·파일 영향·호출자 메타데이터·분석 범위 데이터 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] BlastRadiusAnalyzer의 분석 결과 계약(변경 유형·참조·호출자·정밀도 티어·보고서·요약 문자열)을
//   Git 실행 및 호출 그래프 엔진과 분리해 데이터 스키마 가독성을 높인다.
// [동작] Codable·Sendable 보고서 타입과 3~5파일 슬라이스 판정, SEMANTIC/AST/LEXICAL 티어 배지를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 폭발 반경·호출 그래프·슬라이스 정책 테스트로 검증한다.
// [한계] 민감 경로 분류는 BlastRadiusRiskClassifier에, 실제 분석 실행은 BlastRadiusAnalyzer에 위임한다.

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
    public let callerSymbols: [String]
    public let callLines: [Int]
    public let depth: Int
    public let analysisTier: CallGraphAnalysisTier

    public init(
        file: String,
        matchedSymbols: [String],
        callerSymbols: [String] = [],
        callLines: [Int] = [],
        depth: Int = 1,
        analysisTier: CallGraphAnalysisTier = .lexical
    ) {
        self.file = file
        self.matchedSymbols = matchedSymbols
        self.callerSymbols = callerSymbols
        self.callLines = callLines
        self.depth = depth
        self.analysisTier = analysisTier
    }

    private enum CodingKeys: String, CodingKey {
        case file
        case matchedSymbols
        case callerSymbols
        case callLines
        case depth
        case analysisTier
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.file = try container.decode(String.self, forKey: .file)
        self.matchedSymbols = try container.decodeIfPresent([String].self, forKey: .matchedSymbols) ?? []
        self.callerSymbols = try container.decodeIfPresent([String].self, forKey: .callerSymbols) ?? []
        self.callLines = try container.decodeIfPresent([Int].self, forKey: .callLines) ?? []
        self.depth = try container.decodeIfPresent(Int.self, forKey: .depth) ?? 1
        self.analysisTier = try container.decodeIfPresent(CallGraphAnalysisTier.self, forKey: .analysisTier) ?? .lexical
    }
}

public struct BlastRadiusFileImpact: Codable, Equatable, Sendable {
    public let modifiedFile: String
    public let changeKind: FileChangeKind
    public let oldPath: String?
    public let addedLines: Int
    public let deletedLines: Int
    public let modifiedSymbols: [String]
    public let referencedBy: [String]
    public let references: [BlastRadiusReference]

    public init(
        modifiedFile: String,
        changeKind: FileChangeKind = .modified,
        oldPath: String? = nil,
        addedLines: Int = 0,
        deletedLines: Int = 0,
        modifiedSymbols: [String] = [],
        referencedBy: [String] = [],
        references: [BlastRadiusReference] = []
    ) {
        self.modifiedFile = modifiedFile
        self.changeKind = changeKind
        self.oldPath = oldPath
        self.addedLines = max(0, addedLines)
        self.deletedLines = max(0, deletedLines)
        self.modifiedSymbols = modifiedSymbols
        self.referencedBy = referencedBy
        self.references = references
    }

    public var lineDeltaBadge: String {
        if addedLines == 0 && deletedLines == 0 { return "" }
        if deletedLines == 0 { return "+\(addedLines)" }
        if addedLines == 0 { return "-\(deletedLines)" }
        return "+\(addedLines)/-\(deletedLines)"
    }

    private enum CodingKeys: String, CodingKey {
        case modifiedFile
        case changeKind
        case oldPath
        case addedLines
        case deletedLines
        case modifiedSymbols
        case referencedBy
        case references
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.modifiedFile = try container.decode(String.self, forKey: .modifiedFile)
        self.changeKind = try container.decodeIfPresent(FileChangeKind.self, forKey: .changeKind) ?? .modified
        self.oldPath = try container.decodeIfPresent(String.self, forKey: .oldPath)
        self.addedLines = max(0, try container.decodeIfPresent(Int.self, forKey: .addedLines) ?? 0)
        self.deletedLines = max(0, try container.decodeIfPresent(Int.self, forKey: .deletedLines) ?? 0)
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
    public let maxDepth: Int
    public let analysisTier: CallGraphAnalysisTier
    public let callGraphProviders: [String]
    public let callEdges: [CallGraphEdge]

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
        truncated: Bool = false,
        maxDepth: Int = 1,
        analysisTier: CallGraphAnalysisTier = .lexical,
        callGraphProviders: [String] = [],
        callEdges: [CallGraphEdge] = []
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
        self.maxDepth = max(1, min(maxDepth, 2))
        self.analysisTier = analysisTier
        self.callGraphProviders = callGraphProviders
        self.callEdges = callEdges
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
        case maxDepth
        case analysisTier
        case callGraphProviders
        case callEdges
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
        self.maxDepth = try container.decodeIfPresent(Int.self, forKey: .maxDepth) ?? 1
        self.analysisTier = try container.decodeIfPresent(CallGraphAnalysisTier.self, forKey: .analysisTier) ?? .lexical
        self.callGraphProviders = try container.decodeIfPresent([String].self, forKey: .callGraphProviders) ?? []
        self.callEdges = try container.decodeIfPresent([CallGraphEdge].self, forKey: .callEdges) ?? []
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

    public var analysisTierBadge: String {
        analysisTier.badgeLabel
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
        return "대규모 변경 주의 (수정 \(modifiedFiles.count) · 사람 \(workSlice.humanModifiedFiles.count)/\(BlastRadiusReport.defaultLargeModifiedFileThreshold) · \(maxDepth)-depth \(referencingFiles.count))"
    }

    /// Compact label embedded directly inside the approval button (e.g., "[업무] 1~2/2 · 수정 4 · 함수 3 · 1-depth 2").
    public var buttonBadge: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let tagPrefix = workTagBadge.map { "\($0) · " } ?? ""
        if !modifiedSymbols.isEmpty {
            return "\(tagPrefix)수정 \(modifiedFiles.count) · 함수 \(modifiedSymbols.count) · \(maxDepth)-depth \(referencingFiles.count)"
        }
        return "\(tagPrefix)수정 \(modifiedFiles.count) · \(maxDepth)-depth \(referencingFiles.count)"
    }

    /// Concise deterministic scope tag embedded inside the 1-line Git approval summary.
    public var compactScopeSummary: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let truncationSuffix = truncated ? "+" : ""
        var summaryParts: [String] = ["수정 \(modifiedFiles.count)개"]
        if !referencingFiles.isEmpty {
            summaryParts.append("\(maxDepth)-depth \(referencingFiles.count)\(truncationSuffix)개")
        }
        let sensitiveCategories = sensitivePathCategories
        if !sensitiveCategories.isEmpty {
            summaryParts.append("[민감: \(sensitiveCategories.joined(separator: "·"))]")
        }
        return summaryParts.joined(separator: " · ")
    }

    public var totalAddedLines: Int {
        impacts.reduce(0) { $0 + $1.addedLines }
    }

    public var totalDeletedLines: Int {
        impacts.reduce(0) { $0 + $1.deletedLines }
    }

    public var lineChangeSummary: String {
        let added = totalAddedLines
        let deleted = totalDeletedLines
        if added == 0 && deleted == 0 { return "" }
        if deleted == 0 { return "+\(added)" }
        if added == 0 { return "-\(deleted)" }
        return "+\(added)/-\(deleted)"
    }

    /// Concise non-redundant header for popover disclosure (without repeating the tier badge shown beside it).
    public var disclosureHeaderLine: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let truncationSuffix = truncated ? "+" : ""
        let scopePart = scopeLabel.isEmpty ? "" : "[\(scopeLabel)] "
        let deltaPart = lineChangeSummary.isEmpty ? "" : " (\(lineChangeSummary))"
        return "영향 범위 · \(scopePart)수정 \(modifiedFiles.count)\(deltaPart) · 연관 \(referencingFiles.count)\(truncationSuffix)"
    }

    /// Concise 1-line summary for outbox cards, pending-summary.md, and CLI output.
    public var summaryLine: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let truncationSuffix = truncated ? "+" : ""
        let tagPart = workTagBadge.map { "\($0) " } ?? ""
        let scopePart = scopeLabel.isEmpty ? "" : "[\(scopeLabel)] "
        let symbolPart = modifiedSymbols.isEmpty ? "" : "(함수 \(modifiedSymbols.count)개)"
        return "\(tagPart)\(scopePart)수정 \(modifiedFiles.count)개\(symbolPart) → \(maxDepth)-depth 참조 \(referencingFiles.count)\(truncationSuffix)개 (총 \(totalAffectedCount)\(truncationSuffix)개) \(analysisTierBadge)"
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
