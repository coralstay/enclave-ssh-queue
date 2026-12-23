// ---
// title: BlastRadiusReferenceScanner
// description: 불변 블롭 기반 1-depth 참조 후보 스캔 및 폭발 반경 보고서 조립 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 수정 파일·심볼별 대상 명세 구성, 후보 파일 1-depth 참조 매칭, 보고서 조립을
//   저수준 UTF-8 토큰·O_NOFOLLOW 파일 읽기 헬퍼와 분리해 400줄 이하로 유지한다.
// [동작] 후보 파일 본문에서 수정 심볼과 파일 토큰 일치 항목을 모아 BlastRadiusFileImpact 목록을 조립한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 1-depth 참조 역추적·심볼릭 링크 차단·성능 테스트로 검증한다.
// [한계] 최대 1,500개 추적 파일과 2.5초 스캔 시간 한도 내에서 1-depth 정적 참조만 수집한다.

import Foundation

private struct BlastTargetSpec {
    let file: String
    let oldPath: String?
    let changeKind: FileChangeKind
    let fileExactUTF8: [(bytes: [UInt8], label: String)]
    let asciiWordTokens: [String]
    let unicodeWordTokens: [String]
    let modifiedSymbols: [String]
}

extension BlastRadiusAnalyzer {
    /// Pure 1-depth reference tracer over local files (strictly O_NOFOLLOW regular-file reads; never follows symlinks).
    public static func computeReferences(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]] = [:],
        candidateFiles: [String],
        changeKinds: [String: FileChangeKind] = [:],
        renameOldPaths: [String: String] = [:]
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
            modifiedFiles: modifiedFiles,
            modifiedSymbolsByFile: modifiedSymbolsByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths,
            candidateFiles: scanList,
            blobContentsByPath: contentsByPath,
            scanWasTruncated: truncatedScan || didTimeOut
        )
    }

    internal static func computeReferencesFromBlobs(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]],
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String],
        candidateFiles: [String],
        blobContentsByPath: [String: String],
        scanWasTruncated: Bool
    ) -> BlastRadiusReport {
        let truncatedModified = modifiedFiles.count > maxModifiedFilesToTrace
        let targetPaths = Array(modifiedFiles.prefix(maxModifiedFilesToTrace))
        let targetSpecs = buildTargetSpecs(
            targets: targetPaths,
            modifiedSymbolsByFile: modifiedSymbolsByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths
        )
        let interestingASCIIWords = collectInterestingASCIIWords(from: targetSpecs)

        var refMatchesByTarget: [String: [String: Set<String>]] = [:]
        for targetPath in targetPaths {
            refMatchesByTarget[targetPath] = [:]
        }

        let didTimeOut = scanCandidateFiles(
            candidateFiles: candidateFiles,
            blobContentsByPath: blobContentsByPath,
            targetSpecs: targetSpecs,
            interestingASCIIWords: interestingASCIIWords,
            into: &refMatchesByTarget
        )

        return assembleBlastRadiusReport(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbolsByFile: modifiedSymbolsByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths,
            targetSpecs: targetSpecs,
            refMatchesByTarget: refMatchesByTarget,
            truncatedModified: truncatedModified,
            isTruncated: truncatedModified || scanWasTruncated || didTimeOut
        )
    }

    private static func buildTargetSpecs(
        targets: [String],
        modifiedSymbolsByFile: [String: [String]],
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String]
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
                modifiedSymbols: symbols
            )
        }
    }

    private static func collectInterestingASCIIWords(from targetSpecs: [BlastTargetSpec]) -> Set<String> {
        var words: Set<String> = []
        for spec in targetSpecs {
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
        into refMatchesByTarget: inout [String: [String: Set<String>]]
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
            let matchedASCIIWords = extractPresentASCIIIdentifiers(in: contentBytes, filter: interestingASCIIWords)
            recordMatchesForCandidate(
                candidatePath: relativePath,
                content: content,
                contentBytes: contentBytes,
                matchedASCIIWords: matchedASCIIWords,
                targetSpecs: targetSpecs,
                into: &refMatchesByTarget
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
        into refMatchesByTarget: inout [String: [String: Set<String>]]
    ) {
        for spec in targetSpecs where spec.file != candidatePath {
            let matchedTokens = matchSpecTokens(
                spec: spec,
                content: content,
                contentBytes: contentBytes,
                matchedASCIIWords: matchedASCIIWords
            )
            if !matchedTokens.isEmpty {
                refMatchesByTarget[spec.file, default: [:]][candidatePath, default: []].formUnion(matchedTokens)
            }
        }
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
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String],
        targetSpecs: [BlastTargetSpec],
        refMatchesByTarget: [String: [String: Set<String>]],
        truncatedModified: Bool,
        isTruncated: Bool
    ) -> BlastRadiusReport {
        var allReferencers: Set<String> = []
        var allModifiedSymbols: Set<String> = []
        var impacts: [BlastRadiusFileImpact] = []

        for spec in targetSpecs {
            allModifiedSymbols.formUnion(spec.modifiedSymbols)
            let matchesByFile = refMatchesByTarget[spec.file] ?? [:]
            let references = matchesByFile.keys.sorted().map { referenceFile in
                BlastRadiusReference(file: referenceFile, matchedSymbols: Array(matchesByFile[referenceFile] ?? []).sorted())
            }
            let referenceFileList = references.map(\.file)
            allReferencers.formUnion(referenceFileList)
            impacts.append(
                BlastRadiusFileImpact(
                    modifiedFile: spec.file,
                    changeKind: spec.changeKind,
                    oldPath: spec.oldPath,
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
            truncated: isTruncated
        )
    }
}
