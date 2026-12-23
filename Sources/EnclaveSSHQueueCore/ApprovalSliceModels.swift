// ---
// title: ApprovalSliceModels
// description: 3~5파일 업무 슬라이스 태그·커밋 정보·분할 버킷·요약 공용 데이터 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] ApprovalSlicePolicy의 데이터 모델(업무 태그·커밋 슬라이스·분할 계획 버킷·요약)을
//   정규식 파서와 균등 분할 알고리즘에서 분리해 정책 계약을 독립적으로 읽을 수 있게 한다.
// [동작] Codable·Sendable 슬라이스 데이터 타입과 예산 초과 안내 문구 계산 프로퍼티를 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 슬라이스 모델·정책 테스트로 검증한다.
// [한계] 값 타입 정의만 담당하며 태그 파싱과 균등 분할 계산은 ApprovalSlicePolicy가 수행한다.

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
        if let stepIndex, let stepTotal, stepIndex > 0, stepTotal >= stepIndex {
            return "[\(workName)] \(stepIndex)/\(stepTotal)"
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
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let primary = try container.decodeIfPresent(WorkSliceTag.self, forKey: .primaryWorkTag)
        self.primaryWorkTag = primary
        self.distinctWorkNames = try container.decodeIfPresent([String].self, forKey: .distinctWorkNames)
            ?? (primary.map { [$0.workName] } ?? [])
        self.aggregatedBadgeLabel = try container.decodeIfPresent(String.self, forKey: .aggregatedBadgeLabel)
            ?? primary?.badgeLabel
        self.commits = try container.decodeIfPresent([SliceCommitInfo].self, forKey: .commits) ?? []
        self.humanModifiedFiles = try container.decodeIfPresent([String].self, forKey: .humanModifiedFiles) ?? []
        self.generatedModifiedFiles = try container.decodeIfPresent([String].self, forKey: .generatedModifiedFiles) ?? []
        self.maxModifiedFilesBudget = try container.decodeIfPresent(Int.self, forKey: .maxModifiedFilesBudget)
            ?? ApprovalSlicePolicy.defaultMaxModifiedFiles
        self.exceedsBudget = try container.decodeIfPresent(Bool.self, forKey: .exceedsBudget) ?? false
        self.suggestedSplits = try container.decodeIfPresent([SplitSliceBucket].self, forKey: .suggestedSplits) ?? []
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
        let sliceCount = max(2, suggestedSplits.count)
        return "영향 범위 압축 권고: 사람 수정 파일 \(humanModifiedFiles.count)개 > 상한 \(maxModifiedFilesBudget)개 — [\(name)] (1/\(sliceCount))~(\(sliceCount)/\(sliceCount)) 분할 권장"
    }
}
