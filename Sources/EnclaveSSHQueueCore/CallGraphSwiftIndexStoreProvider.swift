// ---
// title: CallGraphSwiftIndexStoreProvider
// description: Swift 컴파일러 IndexStore(v5) USR 기반 의미 호출 그래프 제공자 (Tier 2 SEMANTIC)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Swift 코드에서 동명이인 메서드·오버로드·프로토콜 요구사항 구현 호출을
//   컴파일러가 확정한 통합 심볼 식별자(USR) 단위로 추적해 오탐과 미탐을 동시에 제거한다.
// [동작] 불변 Git 블롭과 작업 트리 파일·유닛 mtime 일치 여부를 먼저 검증한 뒤
//   libIndexStore.dylib로 수정 심볼의 USR과 1~2 depth 호출자·줄 번호를 추출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 IndexStore 의미 분석·TOCTOU 가드 테스트로 검증한다.
// [한계] 스테이지 상태이거나 미빌드·구버전 .build 인덱스인 파일은 안전하게 Tier 1 AST로 폴백한다.

import Foundation

public struct SwiftIndexStoreCallGraphProvider: CallGraphProvider {
    public let providerID = "swift-indexstore"
    public let tier: CallGraphAnalysisTier = .semantic

    private static let candidateStoreRelativePaths = [
        ".build/out",
        ".build/arm64-apple-macosx/debug/index/store",
        ".build/x86_64-apple-macosx/debug/index/store",
        ".build/debug/index/store",
        ".build/release/index/store",
    ]

    private struct IndexedRecordEntry {
        let relativePath: String
        let recordName: String
        let unitMtimeSeconds: Int64
    }

    private struct TargetSymbolDescriptor {
        let file: String
        let displayName: String
    }

    public init() {}

    public func canAnalyze(query: CallGraphQuery, remainingModifiedFiles: Set<String>) -> Bool {
        guard CallGraphFreshnessGuard.isImmutableCommitHead(query.headRef),
              remainingModifiedFiles.contains(where: { $0.lowercased().hasSuffix(".swift") }),
              SwiftIndexStoreLibrary.resolveAvailableLibraryPath() != nil
        else { return false }
        return resolveIndexStorePath(repoRoot: query.repoRoot) != nil
    }

    public func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult? {
        guard CallGraphFreshnessGuard.isImmutableCommitHead(query.headRef),
              let storePath = resolveIndexStorePath(repoRoot: query.repoRoot),
              let api = SwiftIndexStoreLibrary(),
              let store = api.openStore(atPath: storePath)
        else { return nil }
        defer { api.storeDispose(store) }

        let swiftTargets = targetModifiedFiles.filter { $0.lowercased().hasSuffix(".swift") }.sorted()
        guard !swiftTargets.isEmpty else { return nil }

        let canonicalRepoRoot = URL(fileURLWithPath: query.repoRoot).resolvingSymlinksInPath().path
        let repoRecords = collectRepoRecords(api: api, store: store, canonicalRepoRoot: canonicalRepoRoot)
        guard !repoRecords.isEmpty else { return nil }

        let freshTargets = filterFreshTargets(
            swiftTargets: swiftTargets,
            repoRoot: query.repoRoot,
            blobContentsByPath: query.blobContentsByPath,
            repoRecords: repoRecords
        )
        guard !freshTargets.isEmpty else { return nil }

        let resolvedTargets = resolveTargetUSRs(
            api: api,
            store: store,
            freshTargets: freshTargets,
            repoRecords: repoRecords,
            query: query
        )
        guard !resolvedTargets.coveredFiles.isEmpty else { return nil }

        let edges = collectSemanticEdges(
            api: api,
            store: store,
            repoRecords: repoRecords,
            targetDescriptorsByUSR: resolvedTargets.descriptorsByUSR,
            excludedDepth2Files: resolvedTargets.coveredFiles,
            maxDepth: query.maxDepth
        )
        return CallGraphProviderResult(
            providerID: providerID,
            tier: .semantic,
            coveredModifiedFiles: resolvedTargets.coveredFiles,
            refinedSymbolsByFile: resolvedTargets.refinedSymbolsByFile,
            edges: edges
        )
    }

    private func resolveIndexStorePath(repoRoot: String) -> String? {
        let fileManager = FileManager.default
        for relativePath in Self.candidateStoreRelativePaths {
            let storePath = URL(fileURLWithPath: repoRoot).appendingPathComponent(relativePath).path
            let unitsPath = URL(fileURLWithPath: storePath).appendingPathComponent("v5/units").path
            var isDirectory: ObjCBool = false
            if fileManager.fileExists(atPath: unitsPath, isDirectory: &isDirectory), isDirectory.boolValue {
                return storePath
            }
        }
        return nil
    }

    private func collectRepoRecords(
        api: SwiftIndexStoreLibrary,
        store: UnsafeMutableRawPointer,
        canonicalRepoRoot: String
    ) -> [String: IndexedRecordEntry] {
        let prefix = canonicalRepoRoot.hasSuffix("/") ? canonicalRepoRoot : canonicalRepoRoot + "/"
        var recordsByPath: [String: IndexedRecordEntry] = [:]

        for unitName in api.listUnits(in: store) {
            guard let unitData = api.readUnitRecordDependencies(in: store, unitName: unitName) else {
                continue
            }
            for dependency in unitData.dependencies {
                let canonicalFile = URL(fileURLWithPath: dependency.filePath).resolvingSymlinksInPath().path
                guard canonicalFile.hasPrefix(prefix) else { continue }
                let relativePath = String(canonicalFile.dropFirst(prefix.count))
                guard relativePath.lowercased().hasSuffix(".swift"),
                      !BlastRadiusAnalyzer.isCandidateExcludedFromScan(relativePath)
                else { continue }
                if let existing = recordsByPath[relativePath], existing.unitMtimeSeconds >= unitData.mtimeSeconds {
                    continue
                }
                recordsByPath[relativePath] = IndexedRecordEntry(
                    relativePath: relativePath,
                    recordName: dependency.recordName,
                    unitMtimeSeconds: unitData.mtimeSeconds
                )
            }
        }
        return recordsByPath
    }

    private func filterFreshTargets(
        swiftTargets: [String],
        repoRoot: String,
        blobContentsByPath: [String: String],
        repoRecords: [String: IndexedRecordEntry]
    ) -> [String] {
        var freshTargets: [String] = []
        for relativePath in swiftTargets {
            guard let recordEntry = repoRecords[relativePath],
                  let diskDate = CallGraphFreshnessGuard.verifiedDiskModificationDate(
                      relativePath: relativePath,
                      repoRoot: repoRoot,
                      expectedBlob: blobContentsByPath[relativePath]
                  )
            else { continue }
            if CallGraphFreshnessGuard.isArtifactFresh(
                artifactMtimeSeconds: TimeInterval(recordEntry.unitMtimeSeconds),
                sourceModificationDate: diskDate
            ) {
                freshTargets.append(relativePath)
            }
        }
        return freshTargets
    }

    private func resolveTargetUSRs(
        api: SwiftIndexStoreLibrary,
        store: UnsafeMutableRawPointer,
        freshTargets: [String],
        repoRecords: [String: IndexedRecordEntry],
        query: CallGraphQuery
    ) -> (
        coveredFiles: Set<String>,
        descriptorsByUSR: [String: TargetSymbolDescriptor],
        refinedSymbolsByFile: [String: [String]]
    ) {
        var coveredFiles: Set<String> = []
        var descriptorsByUSR: [String: TargetSymbolDescriptor] = [:]
        var refinedSymbolsByFile: [String: [String]] = [:]

        for targetFile in freshTargets {
            guard let recordEntry = repoRecords[targetFile] else { continue }
            let occurrences = api.readRecordOccurrences(in: store, recordName: recordEntry.recordName)
            let changedLines = Set(query.modifiedLineNumbersByFile[targetFile] ?? [])
            let extractedSymbols = Set(query.modifiedSymbolsByFile[targetFile] ?? [])
            var fileRefinedSymbols: Set<String> = extractedSymbols

            for occurrence in occurrences {
                collectTargetUSRFromOccurrence(
                    occurrence: occurrence,
                    targetFile: targetFile,
                    changedLines: changedLines,
                    extractedSymbols: extractedSymbols,
                    descriptorsByUSR: &descriptorsByUSR,
                    fileRefinedSymbols: &fileRefinedSymbols
                )
            }
            coveredFiles.insert(targetFile)
            let cleaned = fileRefinedSymbols.filter { BlastRadiusAnalyzer.isUsefulSymbol($0) }.sorted()
            if !cleaned.isEmpty {
                refinedSymbolsByFile[targetFile] = cleaned
            }
        }
        return (coveredFiles, descriptorsByUSR, refinedSymbolsByFile)
    }

    private func collectTargetUSRFromOccurrence(
        occurrence: IndexStoreOccurrenceInfo,
        targetFile: String,
        changedLines: Set<Int>,
        extractedSymbols: Set<String>,
        descriptorsByUSR: inout [String: TargetSymbolDescriptor],
        fileRefinedSymbols: inout Set<String>
    ) {
        let baseName = Self.baseSymbolIdentifier(from: occurrence.symbolName)
        let isDeclarationOrDefinition = (occurrence.roles & (IndexStoreRoleMask.declaration | IndexStoreRoleMask.definition)) != 0
        let isNearChangedLine = changedLines.contains(where: { abs($0 - occurrence.line) <= 2 })

        if isDeclarationOrDefinition,
           !occurrence.symbolUSR.isEmpty,
           Self.isEligibleTargetOccurrence(occurrence, baseName: baseName),
           extractedSymbols.contains(baseName) || isNearChangedLine
        {
            descriptorsByUSR[occurrence.symbolUSR] = TargetSymbolDescriptor(file: targetFile, displayName: baseName)
            fileRefinedSymbols.insert(baseName)
            recordOverriddenProtocolUSRs(
                relations: occurrence.relations,
                targetFile: targetFile,
                descriptorsByUSR: &descriptorsByUSR
            )
        }

        guard isNearChangedLine else { return }
        for relation in occurrence.relations
        where (relation.roles & (IndexStoreRoleMask.relationContainedBy | IndexStoreRoleMask.relationCalledBy)) != 0 {
            let enclosingBase = Self.baseSymbolIdentifier(from: relation.symbolName)
            if !relation.symbolUSR.isEmpty,
               !relation.symbolName.hasPrefix("getter:"),
               !relation.symbolName.hasPrefix("setter:"),
               BlastRadiusAnalyzer.isUsefulSymbol(enclosingBase)
            {
                descriptorsByUSR[relation.symbolUSR] = TargetSymbolDescriptor(file: targetFile, displayName: enclosingBase)
                fileRefinedSymbols.insert(enclosingBase)
            }
        }
    }

    private static func isEligibleTargetOccurrence(
        _ occurrence: IndexStoreOccurrenceInfo,
        baseName: String
    ) -> Bool {
        guard (occurrence.roles & IndexStoreRoleMask.implicit) == 0,
              occurrence.symbolKind != IndexStoreRoleMask.parameterSymbolKind,
              occurrence.symbolSubkind == 0,
              !occurrence.symbolName.hasPrefix("getter:"),
              !occurrence.symbolName.hasPrefix("setter:"),
              !occurrence.symbolName.hasPrefix("willSet:"),
              !occurrence.symbolName.hasPrefix("didSet:"),
              !baseName.contains(":")
        else { return false }
        return BlastRadiusAnalyzer.isUsefulSymbol(baseName)
    }

    private func recordOverriddenProtocolUSRs(
        relations: [IndexStoreOccurrenceRelation],
        targetFile: String,
        descriptorsByUSR: inout [String: TargetSymbolDescriptor]
    ) {
        for relation in relations
        where (relation.roles & IndexStoreRoleMask.relationOverrideOf) != 0 && !relation.symbolUSR.isEmpty {
            let overriddenBase = Self.baseSymbolIdentifier(from: relation.symbolName)
            if BlastRadiusAnalyzer.isUsefulSymbol(overriddenBase) {
                descriptorsByUSR[relation.symbolUSR] = TargetSymbolDescriptor(file: targetFile, displayName: overriddenBase)
            }
        }
    }

    private func collectSemanticEdges(
        api: SwiftIndexStoreLibrary,
        store: UnsafeMutableRawPointer,
        repoRecords: [String: IndexedRecordEntry],
        targetDescriptorsByUSR: [String: TargetSymbolDescriptor],
        excludedDepth2Files: Set<String>,
        maxDepth: Int
    ) -> [CallGraphEdge] {
        guard !targetDescriptorsByUSR.isEmpty else { return [] }
        var edges: [CallGraphEdge] = []
        var seenEdges: Set<CallGraphEdge> = []
        var depth1CallerDescriptors: [String: TargetSymbolDescriptor] = [:]

        let sortedPaths = repoRecords.keys.sorted()
        var cachedOccurrences: [String: [IndexStoreOccurrenceInfo]] = [:]
        cachedOccurrences.reserveCapacity(sortedPaths.count)

        for candidatePath in sortedPaths {
            guard let recordEntry = repoRecords[candidatePath] else { continue }
            let occurrences = api.readRecordOccurrences(in: store, recordName: recordEntry.recordName)
            if maxDepth >= 2 {
                cachedOccurrences[candidatePath] = occurrences
            }
            scanOccurrencesForTargets(
                candidatePath: candidatePath,
                occurrences: occurrences,
                targetDescriptorsByUSR: targetDescriptorsByUSR,
                depth: 1,
                seenEdges: &seenEdges,
                into: &edges,
                discoveredCallerUSRs: &depth1CallerDescriptors
            )
        }

        if maxDepth >= 2 && !depth1CallerDescriptors.isEmpty {
            var unusedNextLevel: [String: TargetSymbolDescriptor] = [:]
            for candidatePath in sortedPaths where !excludedDepth2Files.contains(candidatePath) {
                guard let occurrences = cachedOccurrences[candidatePath] else { continue }
                scanOccurrencesForTargets(
                    candidatePath: candidatePath,
                    occurrences: occurrences,
                    targetDescriptorsByUSR: depth1CallerDescriptors,
                    depth: 2,
                    seenEdges: &seenEdges,
                    into: &edges,
                    discoveredCallerUSRs: &unusedNextLevel
                )
            }
        }
        return edges
    }

    private func scanOccurrencesForTargets(
        candidatePath: String,
        occurrences: [IndexStoreOccurrenceInfo],
        targetDescriptorsByUSR: [String: TargetSymbolDescriptor],
        depth: Int,
        seenEdges: inout Set<CallGraphEdge>,
        into edges: inout [CallGraphEdge],
        discoveredCallerUSRs: inout [String: TargetSymbolDescriptor]
    ) {
        let relevantRoleMask = IndexStoreRoleMask.call | IndexStoreRoleMask.reference
        for occurrence in occurrences where (occurrence.roles & relevantRoleMask) != 0 {
            guard let target = targetDescriptorsByUSR[occurrence.symbolUSR],
                  target.file != candidatePath
            else { continue }

            let callerRelation = resolveCallerRelation(from: occurrence.relations)
            let callerSymbol = callerRelation.map { Self.baseSymbolIdentifier(from: $0.symbolName) } ?? "<module>"
            let resolvedCallerName = callerSymbol.isEmpty ? "<module>" : callerSymbol
            let edge = CallGraphEdge(
                callerFile: candidatePath,
                callerSymbol: resolvedCallerName,
                calleeFile: target.file,
                calleeSymbol: target.displayName,
                callLine: occurrence.line,
                depth: depth,
                tier: .semantic
            )
            if seenEdges.insert(edge).inserted {
                edges.append(edge)
            }
            if let callerRelation, !callerRelation.symbolUSR.isEmpty, BlastRadiusAnalyzer.isUsefulSymbol(resolvedCallerName) {
                discoveredCallerUSRs[callerRelation.symbolUSR] = TargetSymbolDescriptor(
                    file: candidatePath,
                    displayName: resolvedCallerName
                )
            }
        }
    }

    private func resolveCallerRelation(from relations: [IndexStoreOccurrenceRelation]) -> IndexStoreOccurrenceRelation? {
        if let calledBy = relations.first(where: { ($0.roles & IndexStoreRoleMask.relationCalledBy) != 0 }) {
            return calledBy
        }
        return relations.first(where: { ($0.roles & IndexStoreRoleMask.relationContainedBy) != 0 })
    }

    internal static func baseSymbolIdentifier(from rawIndexStoreName: String) -> String {
        var cleaned = rawIndexStoreName
        for prefix in ["getter:", "setter:", "willSet:", "didSet:"] where cleaned.hasPrefix(prefix) {
            cleaned = String(cleaned.dropFirst(prefix.count))
            break
        }
        if let parenIndex = cleaned.firstIndex(of: "(") {
            return String(cleaned[..<parenIndex])
        }
        return cleaned
    }
}
