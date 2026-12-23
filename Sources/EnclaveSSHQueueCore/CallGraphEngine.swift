// ---
// title: CallGraphEngine
// description: Tier 2(SEMANTIC) → Tier 1(AST) → Tier 3(LEXICAL) 3계층 하이브리드 호출 그래프 오케스트레이터
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 단일 언어·단일 분석기에 의존하지 않고 저장소 언어와 컴파일 산출물 유무에 따라
//   가장 높은 정밀도 티어(SEMANTIC > AST > LEXICAL)를 자동 선택·결합하는 진입점을 제공한다.
// [동작] 등록된 CallGraphProvider 목록을 티어 내림차순으로 실행해 아직 해석되지 않은 수정 파일들을
//   순차적으로 처리하고 중복 제거·결정론적 정렬된 CallGraphSummary를 반환한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 티어 우선순위·폴백 테스트로 검증한다.
// [한계] 어떤 제공자도 처리하지 못한 비코드 파일(.tf/.sql/.sh 등)은 호출측 BlastRadiusReferenceScanner가 LEXICAL로 보완한다.

import Foundation

public struct CallGraphEngine: Sendable {
    public static let defaultProviders: [any CallGraphProvider] = [
        SwiftIndexStoreCallGraphProvider(),
        JavaBytecodeCallGraphProvider(),
        PythonASTCallGraphProvider(),
        TypeScriptASTCallGraphProvider(),
        BraceSyntaxASTCallGraphProvider(),
    ]

    public let providers: [any CallGraphProvider]

    public init(providers: [any CallGraphProvider] = CallGraphEngine.defaultProviders) {
        self.providers = providers.sorted { $0.tier.rank > $1.tier.rank }
    }

    public func analyze(query: CallGraphQuery) -> CallGraphSummary {
        guard !query.modifiedFiles.isEmpty else {
            return CallGraphSummary()
        }

        var remainingModifiedFiles = Set(query.modifiedFiles)
        var resolvedModifiedFiles: Set<String> = []
        var refinedSymbolsByFile: [String: [String]] = [:]
        var providersUsed: [String] = []
        var highestTier: CallGraphAnalysisTier = .lexical
        var seenEdges: Set<CallGraphEdge> = []
        var collectedEdges: [CallGraphEdge] = []

        for provider in providers {
            guard !remainingModifiedFiles.isEmpty else { break }
            guard provider.canAnalyze(query: query, remainingModifiedFiles: remainingModifiedFiles) else {
                continue
            }
            guard let result = provider.analyze(query: query, targetModifiedFiles: remainingModifiedFiles),
                  !result.coveredModifiedFiles.isEmpty
            else { continue }

            let newlyCovered = result.coveredModifiedFiles.intersection(remainingModifiedFiles)
            guard !newlyCovered.isEmpty else { continue }

            resolvedModifiedFiles.formUnion(newlyCovered)
            remainingModifiedFiles.subtract(newlyCovered)
            providersUsed.append(result.providerID)
            if result.tier > highestTier {
                highestTier = result.tier
            }
            mergeRefinedSymbols(result.refinedSymbolsByFile, into: &refinedSymbolsByFile)
            appendUniqueEdges(result.edges, seenEdges: &seenEdges, into: &collectedEdges)
        }

        let sortedEdges = collectedEdges.sorted(by: Self.compareEdges)
        return CallGraphSummary(
            highestTier: highestTier,
            providersUsed: providersUsed,
            resolvedModifiedFiles: resolvedModifiedFiles,
            refinedSymbolsByFile: refinedSymbolsByFile,
            edges: sortedEdges
        )
    }

    private func mergeRefinedSymbols(
        _ incoming: [String: [String]],
        into destination: inout [String: [String]]
    ) {
        for (file, symbols) in incoming {
            var merged = Set(destination[file] ?? [])
            merged.formUnion(symbols)
            destination[file] = merged.sorted()
        }
    }

    private func appendUniqueEdges(
        _ incoming: [CallGraphEdge],
        seenEdges: inout Set<CallGraphEdge>,
        into destination: inout [CallGraphEdge]
    ) {
        for edge in incoming where seenEdges.insert(edge).inserted {
            destination.append(edge)
        }
    }

    private static func compareEdges(_ lhs: CallGraphEdge, _ rhs: CallGraphEdge) -> Bool {
        if lhs.depth != rhs.depth { return lhs.depth < rhs.depth }
        if lhs.calleeFile != rhs.calleeFile { return lhs.calleeFile < rhs.calleeFile }
        if lhs.callerFile != rhs.callerFile { return lhs.callerFile < rhs.callerFile }
        if lhs.callLine != rhs.callLine { return lhs.callLine < rhs.callLine }
        if lhs.callerSymbol != rhs.callerSymbol { return lhs.callerSymbol < rhs.callerSymbol }
        return lhs.calleeSymbol < rhs.calleeSymbol
    }
}
