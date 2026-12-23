// ---
// title: DiffViewerModels
// description: Diff 미리보기·외부 뷰어 실행 명령·오류 데이터 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] DiffViewerLauncher의 데이터 계약(뷰어 모드·라인 스타일·미리보기 페이로드·실행 명령·오류 타입)을
//   실행 로직과 분리해 공용 인터페이스 가독성과 모듈 경계를 명확히 한다.
// [동작] CLI와 메뉴바 앱이 공유하는 불변 Sendable 값 타입 및 LocalizedError 구현을 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 Diff 미리보기·P4Merge 명령 테스트로 검증한다.
// [한계] 모델 정의만 담당하며 Git 스냅샷 추출이나 외부 프로세스 실행은 DiffViewerLauncher 확장에 위임한다.

import Foundation

public enum FileViewerMode: String, Codable, CaseIterable, Equatable, Identifiable, Sendable {
    case p4merge = "p4merge"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .p4merge: return "P4Merge"
        }
    }

    public var shortBadge: String {
        switch self {
        case .p4merge: return "P4Merge"
        }
    }
}

public enum DiffContentKind: String, Codable, Equatable, Sendable {
    case unifiedDiff
    case referenceSource
    case binaryFile
    case emptyNoChanges
}

public enum DiffLineStyle: String, Codable, Equatable, Sendable {
    case normal
    case added
    case deleted
    case hunkHeader
    case fileHeader
    case matchedReference
}

public struct DiffDisplayLine: Equatable, Identifiable, Sendable {
    public let id: Int
    public let lineNumberLabel: String
    public let text: String
    public let style: DiffLineStyle

    public init(id: Int, lineNumberLabel: String, text: String, style: DiffLineStyle) {
        self.id = id
        self.lineNumberLabel = lineNumberLabel
        self.text = text
        self.style = style
    }
}

public struct DiffTargetDescriptor: Equatable, Sendable {
    public let repoRoot: String
    public let relativePath: String
    public let oldRelativePath: String?
    public let baseRef: String
    public let headRef: String
    public let isReferenceOnly: Bool

    public init(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool = false
    ) {
        self.repoRoot = repoRoot
        self.relativePath = relativePath
        self.oldRelativePath = oldRelativePath
        self.baseRef = baseRef
        self.headRef = headRef
        self.isReferenceOnly = isReferenceOnly
    }
}

public struct DiffPreviewPayload: Equatable, Identifiable, Sendable {
    public let requestID: UUID
    public let repoRoot: String
    public let relativePath: String
    public let oldRelativePath: String?
    public let baseRef: String
    public let headRef: String
    public let isReferenceOnly: Bool
    public let contentKind: DiffContentKind
    public let diffText: String
    public let parsedLines: [DiffDisplayLine]
    public let totalLineCount: Int
    public let isTruncated: Bool
    public let addedLines: Int
    public let deletedLines: Int
    public let matchedLineNumbers: [Int]
    public let errorMessage: String?

    public var id: String {
        "\(requestID.uuidString)::\(repoRoot)::\(relativePath)::\(baseRef)::\(headRef)::\(isReferenceOnly ? "ref" : "mod")"
    }

    public init(
        requestID: UUID = UUID(),
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        contentKind: DiffContentKind = .unifiedDiff,
        diffText: String,
        parsedLines: [DiffDisplayLine] = [],
        totalLineCount: Int = 0,
        isTruncated: Bool = false,
        addedLines: Int = 0,
        deletedLines: Int = 0,
        matchedLineNumbers: [Int] = [],
        errorMessage: String? = nil
    ) {
        self.requestID = requestID
        self.repoRoot = repoRoot
        self.relativePath = relativePath
        self.oldRelativePath = oldRelativePath
        self.baseRef = baseRef
        self.headRef = headRef
        self.isReferenceOnly = isReferenceOnly
        self.contentKind = contentKind
        self.diffText = diffText
        self.parsedLines = parsedLines
        self.totalLineCount = totalLineCount
        self.isTruncated = isTruncated
        self.addedLines = addedLines
        self.deletedLines = deletedLines
        self.matchedLineNumbers = matchedLineNumbers
        self.errorMessage = errorMessage
    }

    public var firstMatchedLine: Int? {
        matchedLineNumbers.first
    }
}

public struct ViewerLaunchCommand: Equatable, Sendable {
    public let executablePath: String
    public let arguments: [String]
    public let summary: String

    public init(executablePath: String, arguments: [String], summary: String) {
        self.executablePath = executablePath
        self.arguments = arguments
        self.summary = summary
    }
}

public enum DiffViewerError: Error, Equatable, LocalizedError {
    case invalidRepositoryRoot
    case invalidGitRef(String)
    case pathEscapesRepository(String)
    case toolNotFound(String)
    case snapshotFailed(String)
    case launchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidRepositoryRoot:
            return "유효한 Git 저장소 경로가 아닙니다."
        case let .invalidGitRef(ref):
            return "안전하지 않은 Git 참조(ref)를 차단했습니다: \(ref)"
        case let .pathEscapesRepository(path):
            return "저장소 경계를 벗어나는 파일 경로를 차단했습니다: \(path)"
        case let .toolNotFound(tool):
            return "외부 뷰어 도구 '\(tool)'를 찾을 수 없습니다. 내장 Diff 뷰어를 사용하거나 도구를 설치하세요."
        case let .snapshotFailed(detail):
            return "불변 스냅샷 생성 실패: \(detail)"
        case let .launchFailed(detail):
            return "외부 뷰어 실행 실패: \(detail)"
        }
    }
}
