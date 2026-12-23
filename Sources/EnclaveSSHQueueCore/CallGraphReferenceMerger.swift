// ---
// title: CallGraphReferenceMerger
// description: 3계층 호출 그래프 간선(SEMANTIC/AST)과 어휘 참조(LEXICAL) 병합 및 언어군 판별 유틸리티
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 동일 언어 코드 파일에서는 호출 그래프(SEMANTIC/AST) 결과를 권위 정본으로 삼아 주석·문자열 오탐을 제거하고,
//   교차 언어 설정·문서·미지원 언어 파일에서는 어휘(LEXICAL) 참조를 누락 없이 보존하는 병합 규칙을 분리한다.
// [동작] 1-depth·2-depth 호출 간선을 수정 파일별 참조 누적기에 매핑하고 언어군 일치 여부를 판정한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift 및 기존 폭발 반경 스위트로 검증한다.
// [한계] 2-depth 간선은 1-depth 간선을 통해 도달한 원본 수정 파일에 귀속되며 3-depth 이상은 수집하지 않는다.

import Foundation

internal struct AccumulatedReferenceMatch {
    var matchedSymbols: Set<String> = []
    var callerTags: Set<String> = []
    var callLines: Set<Int> = []
    var minDepth: Int = 1
    var highestTier: CallGraphAnalysisTier = .lexical

    mutating func mergeLexical(tokens: Set<String>) {
        matchedSymbols.formUnion(tokens)
    }

    mutating func mergeCallEdge(_ edge: CallGraphEdge, isRenamedModuleImport: Bool) {
        let formattedCallee = isRenamedModuleImport ? edge.calleeSymbol : "\(edge.calleeSymbol)()"
        matchedSymbols.insert(formattedCallee)
        callerTags.insert(edge.displayCallerTag)
        if edge.callLine > 0 {
            callLines.insert(edge.callLine)
        }
        if matchedSymbols.count == 1 || edge.depth < minDepth {
            minDepth = edge.depth
        }
        if edge.tier > highestTier {
            highestTier = edge.tier
        }
    }

    func toReference(file: String) -> BlastRadiusReference {
        BlastRadiusReference(
            file: file,
            matchedSymbols: matchedSymbols.sorted(),
            callerSymbols: callerTags.sorted(),
            callLines: callLines.sorted(),
            depth: minDepth,
            analysisTier: highestTier
        )
    }
}

internal enum CallGraphReferenceMerger {
    internal static func codeLanguageFamily(for relativePath: String) -> String? {
        let ext = URL(fileURLWithPath: relativePath).pathExtension.lowercased()
        switch ext {
        case "py": return "python"
        case "ts", "tsx", "js", "jsx", "mjs", "cjs": return "tsjs"
        case "swift": return "swift"
        case "java": return "java"
        case "go": return "go"
        case "kt", "kts": return "kotlin"
        case "rs": return "rust"
        case "c", "cc", "cpp", "cxx", "h", "hpp": return "c_cpp"
        default: return nil
        }
    }

    internal static func isSameCodeLanguageFamily(_ firstPath: String, _ secondPath: String) -> Bool {
        guard let firstFamily = codeLanguageFamily(for: firstPath),
              let secondFamily = codeLanguageFamily(for: secondPath)
        else { return false }
        return firstFamily == secondFamily
    }

    internal static func mergeCallGraphEdges(
        summary: CallGraphSummary,
        renameOldPaths: [String: String],
        into matchesByTarget: inout [String: [String: AccumulatedReferenceMatch]]
    ) {
        var rootModifiedFilesByDepth1Caller: [String: Set<String>] = [:]

        for edge in summary.edges where edge.depth == 1 {
            guard matchesByTarget[edge.calleeFile] != nil else { continue }
            let isRenameImport = isRenameOldStemMatch(calleeFile: edge.calleeFile, calleeSymbol: edge.calleeSymbol, renameOldPaths: renameOldPaths)
            var current = matchesByTarget[edge.calleeFile]?[edge.callerFile] ?? AccumulatedReferenceMatch(minDepth: 1, highestTier: edge.tier)
            current.mergeCallEdge(edge, isRenamedModuleImport: isRenameImport)
            matchesByTarget[edge.calleeFile]?[edge.callerFile] = current
            rootModifiedFilesByDepth1Caller[edge.callerFile, default: []].insert(edge.calleeFile)
        }

        for edge in summary.edges where edge.depth == 2 {
            guard let rootTargets = rootModifiedFilesByDepth1Caller[edge.calleeFile] else { continue }
            for rootModifiedFile in rootTargets where edge.callerFile != rootModifiedFile {
                guard matchesByTarget[rootModifiedFile] != nil else { continue }
                var current = matchesByTarget[rootModifiedFile]?[edge.callerFile]
                    ?? AccumulatedReferenceMatch(minDepth: 2, highestTier: edge.tier)
                current.mergeCallEdge(edge, isRenamedModuleImport: false)
                matchesByTarget[rootModifiedFile]?[edge.callerFile] = current
            }
        }
    }

    private static func isRenameOldStemMatch(
        calleeFile: String,
        calleeSymbol: String,
        renameOldPaths: [String: String]
    ) -> Bool {
        guard let oldPath = renameOldPaths[calleeFile] else { return false }
        let oldStem = URL(fileURLWithPath: oldPath).deletingPathExtension().lastPathComponent
        return calleeSymbol == oldStem
    }
}
