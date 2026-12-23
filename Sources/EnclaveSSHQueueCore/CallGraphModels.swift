// ---
// title: CallGraphModels
// description: 3계층 하이브리드 호출 그래프 분석 티어·간선·질의·제공자 프로토콜 공용 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 어휘 근사 매칭의 동명이인·주석/문자열 오탐과 호출자 함수 누락을 해결하기 위해
//   컴파일러 의미 인덱스(SEMANTIC)·추상 구문 트리(AST)·어휘 폴백(LEXICAL)을 공통 계약으로 통합한다.
// [동작] CallGraphAnalysisTier, CallGraphEdge, CallGraphQuery, CallGraphProviderResult 및 CallGraphProvider 프로토콜을 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 다언어·다계층 테스트로 검증한다.
// [한계] 정적 분석 계약만 정의하며 런타임 리플렉션이나 동적 eval 호출은 표현 범위 밖이다.

import Foundation

public enum CallGraphAnalysisTier: String, Codable, Equatable, Comparable, Sendable {
    case semantic = "SEMANTIC"
    case ast = "AST"
    case lexical = "LEXICAL"

    public var rank: Int {
        switch self {
        case .semantic: return 3
        case .ast: return 2
        case .lexical: return 1
        }
    }

    public var badgeLabel: String {
        "[\(rawValue)]"
    }

    public static func < (lhs: CallGraphAnalysisTier, rhs: CallGraphAnalysisTier) -> Bool {
        lhs.rank < rhs.rank
    }
}

public struct CallGraphEdge: Codable, Equatable, Hashable, Sendable {
    public let callerFile: String
    public let callerSymbol: String
    public let calleeFile: String
    public let calleeSymbol: String
    public let callLine: Int
    public let depth: Int
    public let tier: CallGraphAnalysisTier

    public init(
        callerFile: String,
        callerSymbol: String,
        calleeFile: String,
        calleeSymbol: String,
        callLine: Int,
        depth: Int = 1,
        tier: CallGraphAnalysisTier
    ) {
        self.callerFile = callerFile
        self.callerSymbol = callerSymbol
        self.calleeFile = calleeFile
        self.calleeSymbol = calleeSymbol
        self.callLine = callLine
        self.depth = depth
        self.tier = tier
    }

    public var displayCallerTag: String {
        let formattedCaller = callerSymbol == "<module>" ? "<top-level>" : "\(callerSymbol)()"
        if callLine > 0 {
            return "\(formattedCaller)@L\(callLine)"
        }
        return formattedCaller
    }
}

public struct CallGraphQuery: Sendable {
    public let repoRoot: String
    public let headRef: String
    public let modifiedFiles: [String]
    public let modifiedLineNumbersByFile: [String: [Int]]
    public let modifiedSymbolsByFile: [String: [String]]
    public let renameOldPaths: [String: String]
    public let candidateFiles: [String]
    public let blobContentsByPath: [String: String]
    public let maxDepth: Int

    public init(
        repoRoot: String,
        headRef: String,
        modifiedFiles: [String],
        modifiedLineNumbersByFile: [String: [Int]] = [:],
        modifiedSymbolsByFile: [String: [String]] = [:],
        renameOldPaths: [String: String] = [:],
        candidateFiles: [String],
        blobContentsByPath: [String: String],
        maxDepth: Int = 1
    ) {
        self.repoRoot = repoRoot
        self.headRef = headRef
        self.modifiedFiles = modifiedFiles
        self.modifiedLineNumbersByFile = modifiedLineNumbersByFile
        self.modifiedSymbolsByFile = modifiedSymbolsByFile
        self.renameOldPaths = renameOldPaths
        self.candidateFiles = candidateFiles
        self.blobContentsByPath = blobContentsByPath
        self.maxDepth = max(1, min(maxDepth, 2))
    }
}

public struct CallGraphProviderResult: Equatable, Sendable {
    public let providerID: String
    public let tier: CallGraphAnalysisTier
    public let coveredModifiedFiles: Set<String>
    public let refinedSymbolsByFile: [String: [String]]
    public let edges: [CallGraphEdge]

    public init(
        providerID: String,
        tier: CallGraphAnalysisTier,
        coveredModifiedFiles: Set<String>,
        refinedSymbolsByFile: [String: [String]] = [:],
        edges: [CallGraphEdge]
    ) {
        self.providerID = providerID
        self.tier = tier
        self.coveredModifiedFiles = coveredModifiedFiles
        self.refinedSymbolsByFile = refinedSymbolsByFile
        self.edges = edges
    }
}

public struct CallGraphSummary: Equatable, Sendable {
    public let highestTier: CallGraphAnalysisTier
    public let providersUsed: [String]
    public let resolvedModifiedFiles: Set<String>
    public let refinedSymbolsByFile: [String: [String]]
    public let edges: [CallGraphEdge]

    public init(
        highestTier: CallGraphAnalysisTier = .lexical,
        providersUsed: [String] = [],
        resolvedModifiedFiles: Set<String> = [],
        refinedSymbolsByFile: [String: [String]] = [:],
        edges: [CallGraphEdge] = []
    ) {
        self.highestTier = highestTier
        self.providersUsed = providersUsed
        self.resolvedModifiedFiles = resolvedModifiedFiles
        self.refinedSymbolsByFile = refinedSymbolsByFile
        self.edges = edges
    }
}

public protocol CallGraphProvider: Sendable {
    var providerID: String { get }
    var tier: CallGraphAnalysisTier { get }
    func canAnalyze(query: CallGraphQuery, remainingModifiedFiles: Set<String>) -> Bool
    func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult?
}
