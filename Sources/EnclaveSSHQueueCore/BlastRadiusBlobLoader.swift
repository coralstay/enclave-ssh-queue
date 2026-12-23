// ---
// title: BlastRadiusBlobLoader
// description: 불변 Git 트리(ls-tree/ls-files) 배치 블롭 적재 및 커밋 슬라이스 로그 파서 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] cat-file --batch 기반 불변 블롭 일괄 적재와 git log 커밋 슬라이스 파싱을
//   변경 범위 선택 로직(BlastRadiusGitScope)에서 분리해 파일 길이를 400줄 이하로 유지한다.
// [동작] NUL 구분자(-z) 트리 목록과 200건 단위 cat-file --batch 스트림, 레코드 구분자(\x1e/\x1f) 로그를 파싱한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 배치 블롭·한글 경로·루트/머지 커밋 슬라이스 테스트로 검증한다.
// [한계] 최대 1,500개 추적 파일과 파일당 512KiB 이하 비바이너리 텍스트만 적재한다.

import Foundation

extension BlastRadiusAnalyzer {
    internal struct CandidateBlobSet {
        let orderedPaths: [String]
        let contents: [String: String]
        let truncated: Bool
    }

    private struct TreeEntry {
        let path: String
        let oid: String
    }

    internal static func loadImmutableCandidateBlobs(repoRoot: String, headRef: String) -> CandidateBlobSet? {
        guard !headRef.isEmpty,
              let entries = collectCandidateTreeEntries(repoRoot: repoRoot, headRef: headRef)
        else { return nil }

        let isTruncated = entries.count > maxTrackedFilesToScan
        let selectedEntries = Array(entries.prefix(maxTrackedFilesToScan))
        let orderedPaths = selectedEntries.map(\.path)
        guard !selectedEntries.isEmpty else {
            return CandidateBlobSet(orderedPaths: [], contents: [:], truncated: isTruncated)
        }

        var contentsByPath: [String: String] = [:]
        contentsByPath.reserveCapacity(selectedEntries.count)
        let batchChunkSize = 200
        var chunkStart = 0
        while chunkStart < selectedEntries.count {
            let chunkEnd = min(selectedEntries.count, chunkStart + batchChunkSize)
            let chunk = Array(selectedEntries[chunkStart..<chunkEnd])
            let stdinPayload = chunk.map { "\($0.oid)\n" }.joined()
            if let batchOutput = runGitData(
                repoRoot: repoRoot,
                args: ["cat-file", "--batch"],
                stdinData: Data(stdinPayload.utf8),
                maxBytes: maxBatchOutputBytes
            ) {
                parseCatFileBatchOutput(batchOutput, entries: chunk.map(\.path), into: &contentsByPath)
            }
            chunkStart = chunkEnd
        }
        return CandidateBlobSet(orderedPaths: orderedPaths, contents: contentsByPath, truncated: isTruncated)
    }

    internal static func collectSliceCommits(
        repoRoot: String,
        baseRef: String,
        headRef: String,
        maxModifiedFiles: Int
    ) -> [SliceCommitInfo] {
        guard headRef != DiffViewerLauncher.stagedHeadSentinel, !headRef.isEmpty else {
            return []
        }
        let gitArguments: [String]
        if baseRef.isEmpty {
            gitArguments = [
                "log", "-n", "1", "-m", "--first-parent", "--root", "-z",
                "--format=%x1e%H%x1f%s%x00", "--name-only", headRef,
            ]
        } else {
            gitArguments = [
                "log", "--reverse", "-m", "--first-parent", "-z",
                "--format=%x1e%H%x1f%s%x00", "--name-only", "\(baseRef)..\(headRef)",
            ]
        }
        guard let data = runGitData(repoRoot: repoRoot, args: gitArguments, maxBytes: maxGitOutputBytes),
              !data.isEmpty
        else { return [] }

        return parseSliceCommitLog(data, maxModifiedFiles: max(1, maxModifiedFiles))
    }

    private static func collectCandidateTreeEntries(repoRoot: String, headRef: String) -> [TreeEntry]? {
        if headRef == DiffViewerLauncher.stagedHeadSentinel {
            guard let data = runGitData(repoRoot: repoRoot, args: ["ls-files", "-s", "-z"], maxBytes: maxGitOutputBytes) else {
                return nil
            }
            return parseIndexStageEntries(data)
        }
        guard let data = runGitData(repoRoot: repoRoot, args: ["ls-tree", "-r", "-l", "-z", headRef], maxBytes: maxGitOutputBytes) else {
            return nil
        }
        return parseCommitTreeEntries(data)
    }

    private static func parseIndexStageEntries(_ data: Data) -> [TreeEntry] {
        var entries: [TreeEntry] = []
        for token in splitNUL(data) {
            guard let tabIndex = token.firstIndex(of: "\t") else { continue }
            let metadata = token[..<tabIndex].split(separator: " ")
            guard metadata.count >= 3 else { continue }
            let mode = metadata[0]
            let oid = String(metadata[1])
            let stage = metadata[2]
            guard (mode == "100644" || mode == "100755"), stage == "0" else { continue }
            let path = String(token[token.index(after: tabIndex)...])
            guard !path.isEmpty, !isCandidateExcludedFromScan(path), !isLikelyBinary(path) else { continue }
            entries.append(TreeEntry(path: path, oid: oid))
        }
        return entries
    }

    private static func parseCommitTreeEntries(_ data: Data) -> [TreeEntry] {
        var entries: [TreeEntry] = []
        for token in splitNUL(data) {
            guard let tabIndex = token.firstIndex(of: "\t") else { continue }
            let metadata = token[..<tabIndex].split(separator: " ", omittingEmptySubsequences: true)
            guard metadata.count >= 4 else { continue }
            let mode = metadata[0]
            let objectType = metadata[1]
            let oid = String(metadata[2])
            let byteSize = Int(metadata[3]) ?? -1
            guard (mode == "100644" || mode == "100755"),
                  objectType == "blob",
                  byteSize > 0,
                  byteSize <= maxFileBytes
            else { continue }
            let path = String(token[token.index(after: tabIndex)...])
            guard !path.isEmpty, !isCandidateExcludedFromScan(path), !isLikelyBinary(path) else { continue }
            entries.append(TreeEntry(path: path, oid: oid))
        }
        return entries
    }

    private static func parseCatFileBatchOutput(
        _ data: Data,
        entries: [String],
        into contentsByPath: inout [String: String]
    ) {
        let bytes = Array(data)
        var cursor = 0
        var entryIndex = 0
        while cursor < bytes.count && entryIndex < entries.count {
            guard let newlineIndex = bytes[cursor...].firstIndex(of: 0x0A) else { break }
            let header = String(decoding: bytes[cursor..<newlineIndex], as: UTF8.self)
            cursor = newlineIndex + 1
            let path = entries[entryIndex]
            entryIndex += 1

            if header.hasSuffix(" missing") || header.hasSuffix(" ambiguous") {
                continue
            }
            let parts = header.split(separator: " ")
            guard parts.count >= 3, let byteSize = Int(parts[2]), byteSize >= 0, cursor + byteSize <= bytes.count else {
                break
            }
            if parts[1] == "blob", byteSize > 0, byteSize <= maxFileBytes {
                let slice = bytes[cursor..<(cursor + byteSize)]
                if !slice.prefix(1024).contains(0) {
                    contentsByPath[path] = String(decoding: slice, as: UTF8.self)
                }
            }
            cursor += byteSize
            if cursor < bytes.count && bytes[cursor] == 0x0A {
                cursor += 1
            }
        }
    }

    private static func parseSliceCommitLog(_ data: Data, maxModifiedFiles: Int) -> [SliceCommitInfo] {
        var commits: [SliceCommitInfo] = []
        var currentSHA = ""
        var currentSubject = ""
        var currentFiles: [String] = []

        for rawToken in splitNUL(data) {
            let strippedToken = stripLeadingNewlines(rawToken)
            if strippedToken.isEmpty { continue }

            if let header = parseCommitLogRecordHeader(strippedToken) {
                if let built = buildSliceCommitInfo(
                    sha: currentSHA,
                    subject: currentSubject,
                    files: currentFiles,
                    maxModifiedFiles: maxModifiedFiles
                ) {
                    commits.append(built)
                }
                currentSHA = header.sha
                currentSubject = header.subject
                currentFiles = header.trailingFile.isEmpty ? [] : [header.trailingFile]
                continue
            }
            if !currentSHA.isEmpty {
                currentFiles.append(strippedToken)
            }
        }

        if let built = buildSliceCommitInfo(
            sha: currentSHA,
            subject: currentSubject,
            files: currentFiles,
            maxModifiedFiles: maxModifiedFiles
        ) {
            commits.append(built)
        }
        return commits
    }

    private static func stripLeadingNewlines(_ text: String) -> String {
        var trimmed = text
        while trimmed.hasPrefix("\n") {
            trimmed.removeFirst()
        }
        return trimmed
    }

    private static func parseCommitLogRecordHeader(
        _ token: String
    ) -> (sha: String, subject: String, trailingFile: String)? {
        guard token.hasPrefix("\u{1E}") else { return nil }
        let afterRecordSeparator = String(token.dropFirst())
        let headerPart: String
        let trailingFile: String
        if let newlineIndex = afterRecordSeparator.firstIndex(of: "\n") {
            headerPart = String(afterRecordSeparator[..<newlineIndex])
            trailingFile = stripLeadingNewlines(
                String(afterRecordSeparator[afterRecordSeparator.index(after: newlineIndex)...])
            )
        } else {
            headerPart = afterRecordSeparator
            trailingFile = ""
        }
        guard let unitSeparatorIndex = headerPart.firstIndex(of: "\u{1F}") else { return nil }
        let candidateSHA = String(headerPart[..<unitSeparatorIndex])
        guard isHexSHA(candidateSHA) else { return nil }
        let subject = String(headerPart[headerPart.index(after: unitSeparatorIndex)...])
        return (candidateSHA, subject, trailingFile)
    }

    private static func buildSliceCommitInfo(
        sha: String,
        subject: String,
        files: [String],
        maxModifiedFiles: Int
    ) -> SliceCommitInfo? {
        guard !sha.isEmpty else { return nil }
        let uniqueFiles = Array(Set(files.filter { !$0.isEmpty })).sorted()
        let generatedCount = uniqueFiles.filter { ApprovalSlicePolicy.isGeneratedPath($0) }.count
        let humanCount = uniqueFiles.count - generatedCount
        return SliceCommitInfo(
            shortSHA: String(sha.prefix(7)),
            subject: subject,
            workTag: ApprovalSlicePolicy.parseWorkSliceTag(from: subject),
            files: uniqueFiles,
            humanFileCount: humanCount,
            generatedFileCount: generatedCount,
            exceedsBudget: humanCount > maxModifiedFiles
        )
    }
}
