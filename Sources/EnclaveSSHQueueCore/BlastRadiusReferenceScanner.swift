// ---
// title: BlastRadiusReferenceScanner
// description: 3계층 하이브리드 호출 그래프(SEMANTIC/AST)와 불변 블롭 어휘 참조(LEXICAL) 통합 스캐너
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 수정 파일·심볼의 영향 범위를 계산할 때 컴파일러 인덱스(Tier 2)와 추상 구문 트리(Tier 1)로
//   동일 언어 오탐을 제거하고, 미지원 언어·교차 언어 설정 참조는 어휘 스캔(Tier 3)으로 보완한다.
// [동작] CallGraphEngine 분석 결과와 불변 블롭 어휘 일치를 병합해 정밀도 티어·호출자·줄 번호가 포함된 보고서를 조립한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 1/2-depth 호출 그래프·심볼릭 링크 차단·성능 테스트로 검증한다.
// [한계] 최대 1,500개 추적 파일과 2.5초 어휘 스캔 시간 한도 내에서 1~2 depth 정적 참조만 수집한다.

import Foundation

private struct BlastTargetSpec {
    let file: String
    let oldPath: String?
    let changeKind: FileChangeKind
    let fileExactUTF8: [(bytes: [UInt8], label: String)]
    let asciiWordTokens: [String]
    let unicodeWordTokens: [String]
    let modifiedSymbols: [String]
    let isResolvedByCallGraph: Bool
}

extension BlastRadiusAnalyzer {
    /// Pure 1/2-depth reference tracer over local files (strictly O_NOFOLLOW regular-file reads; never follows symlinks).
    public static func computeReferences(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]] = [:],
        candidateFiles: [String],
        changeKinds: [String: FileChangeKind] = [:],
        renameOldPaths: [String: String] = [:],
        headRef: String = "",
        modifiedLineNumbersByFile: [String: [Int]] = [:],
        addedLinesByFile: [String: Int] = [:],
        deletedLinesByFile: [String: Int] = [:],
        maxDepth: Int = 1,
        callGraphEngine: CallGraphEngine = CallGraphEngine()
    ) -> BlastRadiusReport {
        let scannable = candidateFiles.filter { relativePath in
            !relativePath.isEmpty && !isCandidateExcludedFromScan(relativePath) && !isLikelyBinary(relativePath)
        }
        let truncatedScan = scannable.count > maxTrackedFilesToScan
        let scanList = Array(scannable.prefix(maxTrackedFilesToScan))

        var contentsByPath: [String: String] = [:]
        contentsByPath.reserveCapacity(min(scanList.count, 256))
        let deadline = Date().addingTimeInterval(2.0)
        var didTimeOut = false

        for relativePath in scanList {
            if Date() >= deadline {
                didTimeOut = true
                break
            }
            guard let data = readRegularFileNoFollow(relativePath: relativePath, inside: repoRoot, maxBytes: maxFileBytes),
                  !data.isEmpty,
                  !data.prefix(1024).contains(0)
            else { continue }
            contentsByPath[relativePath] = String(decoding: data, as: UTF8.self)
        }

        return computeReferencesFromBlobs(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            headRef: headRef,
            modifiedFiles: modifiedFiles,
            modifiedSymbolsByFile: modifiedSymbolsByFile,
            modifiedLineNumbersByFile: modifiedLineNumbersByFile,
            addedLinesByFile: addedLinesByFile,
            deletedLinesByFile: deletedLinesByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths,
            candidateFiles: scanList,
            blobContentsByPath: contentsByPath,
            scanWasTruncated: truncatedScan || didTimeOut,
            maxDepth: maxDepth,
            callGraphEngine: callGraphEngine
        )
    }

    internal static func computeReferencesFromBlobs(
        repoRoot: String,
        scopeLabel: String,
        headRef: String = "",
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]],
        modifiedLineNumbersByFile: [String: [Int]] = [:],
        addedLinesByFile: [String: Int] = [:],
        deletedLinesByFile: [String: Int] = [:],
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String],
        candidateFiles: [String],
        blobContentsByPath: [String: String],
        scanWasTruncated: Bool,
        maxDepth: Int = 1,
        callGraphEngine: CallGraphEngine = CallGraphEngine()
    ) -> BlastRadiusReport {
        let clampedDepth = max(1, min(maxDepth, 2))
        let truncatedModified = modifiedFiles.count > maxModifiedFilesToTrace
        let targetPaths = Array(modifiedFiles.prefix(maxModifiedFilesToTrace))

        let callGraphQuery = CallGraphQuery(
            repoRoot: repoRoot,
            headRef: headRef,
            modifiedFiles: targetPaths,
            modifiedLineNumbersByFile: modifiedLineNumbersByFile,
            modifiedSymbolsByFile: modifiedSymbolsByFile,
            renameOldPaths: renameOldPaths,
            candidateFiles: candidateFiles,
            blobContentsByPath: blobContentsByPath,
            maxDepth: clampedDepth
        )
        let callGraphSummary = callGraphEngine.analyze(query: callGraphQuery)
        let mergedSymbolsByFile = mergeModifiedSymbols(
            extracted: modifiedSymbolsByFile,
            refined: callGraphSummary.refinedSymbolsByFile
        )

        let targetSpecs = buildTargetSpecs(
            targets: targetPaths,
            modifiedSymbolsByFile: mergedSymbolsByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths,
            resolvedFiles: callGraphSummary.resolvedModifiedFiles
        )
        let interestingASCIIWords = collectInterestingASCIIWords(from: targetSpecs)

        var matchesByTarget: [String: [String: AccumulatedReferenceMatch]] = [:]
        for targetPath in targetPaths {
            matchesByTarget[targetPath] = [:]
        }

        CallGraphReferenceMerger.mergeCallGraphEdges(
            summary: callGraphSummary,
            renameOldPaths: renameOldPaths,
            into: &matchesByTarget
        )

        let didTimeOut = scanCandidateFiles(
            candidateFiles: candidateFiles,
            blobContentsByPath: blobContentsByPath,
            targetSpecs: targetSpecs,
            interestingASCIIWords: interestingASCIIWords,
            into: &matchesByTarget
        )

        return assembleBlastRadiusReport(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbolsByFile: mergedSymbolsByFile,
            addedLinesByFile: addedLinesByFile,
            deletedLinesByFile: deletedLinesByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths,
            targetSpecs: targetSpecs,
            matchesByTarget: matchesByTarget,
            callGraphSummary: callGraphSummary,
            maxDepth: clampedDepth,
            truncatedModified: truncatedModified,
            isTruncated: truncatedModified || scanWasTruncated || didTimeOut
        )
    }

    private static func mergeModifiedSymbols(
        extracted: [String: [String]],
        refined: [String: [String]]
    ) -> [String: [String]] {
        var merged = extracted
        for (file, symbols) in refined {
            var symbolSet = Set(merged[file] ?? [])
            symbolSet.formUnion(symbols)
            let cleaned = symbolSet.filter { isUsefulSymbol($0) }.sorted().prefix(maxSymbolsPerFile)
            merged[file] = Array(cleaned)
        }
        return merged
    }

    private static func buildTargetSpecs(
        targets: [String],
        modifiedSymbolsByFile: [String: [String]],
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String],
        resolvedFiles: Set<String>
    ) -> [BlastTargetSpec] {
        targets.map { path in
            let oldPath = renameOldPaths[path]
            var exactTokens = referenceTokens(for: path).exact
            var wordTokens = referenceTokens(for: path).word
            if let oldPath {
                let oldTokens = referenceTokens(for: oldPath)
                exactTokens = Array(Set(exactTokens + oldTokens.exact))
                wordTokens = Array(Set(wordTokens + oldTokens.word))
            }
            let exactUTF8 = exactTokens.map { (Array($0.utf8), URL(fileURLWithPath: $0).lastPathComponent) }
            let asciiWords = wordTokens.filter { isPureASCIIIdentifier($0) }
            let unicodeWords = wordTokens.filter { !isPureASCIIIdentifier($0) }
            let symbols = (modifiedSymbolsByFile[path] ?? []).filter { isUsefulSymbol($0) }
            return BlastTargetSpec(
                file: path,
                oldPath: oldPath,
                changeKind: changeKinds[path] ?? .modified,
                fileExactUTF8: exactUTF8,
                asciiWordTokens: asciiWords,
                unicodeWordTokens: unicodeWords,
                modifiedSymbols: symbols,
                isResolvedByCallGraph: resolvedFiles.contains(path)
            )
        }
    }

    private static func collectInterestingASCIIWords(from targetSpecs: [BlastTargetSpec]) -> Set<String> {
        var words: Set<String> = []
        for spec in targetSpecs where !spec.isResolvedByCallGraph {
            words.formUnion(spec.modifiedSymbols)
            words.formUnion(spec.asciiWordTokens)
        }
        return words
    }

    private static func scanCandidateFiles(
        candidateFiles: [String],
        blobContentsByPath: [String: String],
        targetSpecs: [BlastTargetSpec],
        interestingASCIIWords: Set<String>,
        into matchesByTarget: inout [String: [String: AccumulatedReferenceMatch]]
    ) -> Bool {
        let deadline = Date().addingTimeInterval(2.5)
        for relativePath in candidateFiles {
            if Date() >= deadline {
                return true
            }
            guard !isCandidateExcludedFromScan(relativePath),
                  let content = blobContentsByPath[relativePath]
            else { continue }

            let contentBytes = Array(content.utf8)
            let matchedASCIIWords = interestingASCIIWords.isEmpty
                ? Set<String>()
                : extractPresentASCIIIdentifiers(in: contentBytes, filter: interestingASCIIWords)
            recordMatchesForCandidate(
                candidatePath: relativePath,
                content: content,
                contentBytes: contentBytes,
                matchedASCIIWords: matchedASCIIWords,
                targetSpecs: targetSpecs,
                into: &matchesByTarget
            )
        }
        return false
    }

    private static func recordMatchesForCandidate(
        candidatePath: String,
        content: String,
        contentBytes: [UInt8],
        matchedASCIIWords: Set<String>,
        targetSpecs: [BlastTargetSpec],
        into matchesByTarget: inout [String: [String: AccumulatedReferenceMatch]]
    ) {
        for spec in targetSpecs where spec.file != candidatePath {
            if spec.isResolvedByCallGraph {
                if CallGraphReferenceMerger.isSameCodeLanguageFamily(spec.file, candidatePath) {
                    continue
                }
                let crossLangTokens = matchExactFileTokensOnly(spec: spec, contentBytes: contentBytes)
                if !crossLangTokens.isEmpty {
                    var current = matchesByTarget[spec.file]?[candidatePath] ?? AccumulatedReferenceMatch()
                    current.mergeLexical(tokens: crossLangTokens)
                    matchesByTarget[spec.file]?[candidatePath] = current
                }
                continue
            }

            let matchedTokens = matchSpecTokens(
                spec: spec,
                content: content,
                contentBytes: contentBytes,
                matchedASCIIWords: matchedASCIIWords
            )
            if !matchedTokens.isEmpty {
                var current = matchesByTarget[spec.file]?[candidatePath] ?? AccumulatedReferenceMatch()
                current.mergeLexical(tokens: matchedTokens)
                matchesByTarget[spec.file]?[candidatePath] = current
            }
        }
    }

    private static func matchExactFileTokensOnly(spec: BlastTargetSpec, contentBytes: [UInt8]) -> Set<String> {
        var matched: Set<String> = []
        for exactToken in spec.fileExactUTF8 where containsUTF8Bytes(contentBytes, needle: exactToken.bytes) {
            matched.insert(exactToken.label)
            break
        }
        return matched
    }

    private static func matchSpecTokens(
        spec: BlastTargetSpec,
        content: String,
        contentBytes: [UInt8],
        matchedASCIIWords: Set<String>
    ) -> Set<String> {
        var matched: Set<String> = []
        for symbol in spec.modifiedSymbols where matchedASCIIWords.contains(symbol) {
            matched.insert("\(symbol)()")
        }
        for exactToken in spec.fileExactUTF8 where containsUTF8Bytes(contentBytes, needle: exactToken.bytes) {
            matched.insert(exactToken.label)
            break
        }
        for stem in spec.asciiWordTokens where matchedASCIIWords.contains(stem) {
            matched.insert(stem)
        }
        for stem in spec.unicodeWordTokens where containsWholeWord(content, word: stem) {
            matched.insert(stem)
        }
        return matched
    }

    private static func assembleBlastRadiusReport(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]],
        addedLinesByFile: [String: Int],
        deletedLinesByFile: [String: Int],
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String],
        targetSpecs: [BlastTargetSpec],
        matchesByTarget: [String: [String: AccumulatedReferenceMatch]],
        callGraphSummary: CallGraphSummary,
        maxDepth: Int,
        truncatedModified: Bool,
        isTruncated: Bool
    ) -> BlastRadiusReport {
        var allReferencers: Set<String> = []
        var allModifiedSymbols: Set<String> = []
        var impacts: [BlastRadiusFileImpact] = []

        for spec in targetSpecs {
            allModifiedSymbols.formUnion(spec.modifiedSymbols)
            let matchesByFile = matchesByTarget[spec.file] ?? [:]
            let references = matchesByFile.keys.sorted().compactMap { referenceFile -> BlastRadiusReference? in
                guard let match = matchesByFile[referenceFile] else { return nil }
                return match.toReference(file: referenceFile)
            }
            let referenceFileList = references.map(\.file)
            allReferencers.formUnion(referenceFileList)
            impacts.append(
                BlastRadiusFileImpact(
                    modifiedFile: spec.file,
                    changeKind: spec.changeKind,
                    oldPath: spec.oldPath,
                    addedLines: addedLinesByFile[spec.file] ?? 0,
                    deletedLines: deletedLinesByFile[spec.file] ?? 0,
                    modifiedSymbols: spec.modifiedSymbols,
                    referencedBy: referenceFileList,
                    references: references
                )
            )
        }

        if truncatedModified {
            for overflowPath in modifiedFiles.dropFirst(maxModifiedFilesToTrace) {
                let symbols = (modifiedSymbolsByFile[overflowPath] ?? []).filter { isUsefulSymbol($0) }
                allModifiedSymbols.formUnion(symbols)
                impacts.append(
                    BlastRadiusFileImpact(
                        modifiedFile: overflowPath,
                        changeKind: changeKinds[overflowPath] ?? .modified,
                        oldPath: renameOldPaths[overflowPath],
                        addedLines: addedLinesByFile[overflowPath] ?? 0,
                        deletedLines: deletedLinesByFile[overflowPath] ?? 0,
                        modifiedSymbols: symbols,
                        referencedBy: [],
                        references: []
                    )
                )
            }
        }

        return BlastRadiusReport(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbols: Array(allModifiedSymbols).sorted(),
            referencingFiles: Array(allReferencers).sorted(),
            impacts: impacts,
            truncated: isTruncated,
            maxDepth: maxDepth,
            analysisTier: callGraphSummary.highestTier,
            callGraphProviders: callGraphSummary.providersUsed,
            callEdges: callGraphSummary.edges
        )
    }
}
