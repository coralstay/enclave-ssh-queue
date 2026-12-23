// ---
// title: DiffViewerPreview
// description: 불변 Git 객체 기반 Unified Diff 및 참조 파일 미리보기 페이로드 조립 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Diff 미리보기 페이로드 조립(바이너리 감지·참조 소스 하이라이트·160KB 상한)을
//   라인 단위 파서(DiffViewerLineParser)와 분리해 400줄 이하로 유지한다.
// [동작] 검증된 Git 커밋/인덱스에서 Unified Diff와 참조 소스 미리보기를 생성해 DiffPreviewPayload로 반환한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 Diff 미리보기·바이너리 테스트로 검증한다.
// [한계] 바이너리 파일은 텍스트 Diff 대신 안내 메시지를 반환하며 최대 3,000줄·160KB 초과분은 절단된다.

import Foundation

extension DiffViewerLauncher {
    /// Builds an immutable diff or reference-file preview straight from Git commit/index objects (TOCTOU-safe).
    /// Pre-parses display lines off the main thread with bounded line & per-line char caps.
    public static func buildPreview(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        matchedSymbols: [String] = []
    ) -> DiffPreviewPayload {
        do {
            _ = try validateRelativePath(relativePath, inside: repoRoot)
            if let oldPath = oldRelativePath {
                _ = try validateRelativePath(oldPath, inside: repoRoot)
            }
            try validateGitRef(baseRef)
            try validateGitRef(headRef)
        } catch {
            return errorPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly,
                message: error.localizedDescription
            )
        }

        if isReferenceOnly {
            return buildReferencePreview(
                repoRoot: repoRoot,
                relativePath: relativePath,
                baseRef: baseRef,
                headRef: headRef,
                matchedSymbols: matchedSymbols
            )
        }

        let diffOutcome = fetchUnifiedDiff(
            repoRoot: repoRoot,
            relativePath: relativePath,
            oldRelativePath: oldRelativePath,
            baseRef: baseRef,
            headRef: headRef
        )
        switch diffOutcome {
        case let .failure(error):
            return errorPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: false,
                message: error.localizedDescription
            )
        case let .success(rawDiffData):
            return buildUnifiedDiffPayload(
                rawDiffData: rawDiffData,
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef
            )
        }
    }

    private static func buildUnifiedDiffPayload(
        rawDiffData: Data,
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String?,
        baseRef: String,
        headRef: String
    ) -> DiffPreviewPayload {
        if isBinaryData(rawDiffData) {
            let notice = "(바이너리 파일은 텍스트 Diff를 표시할 수 없습니다)"
            return singleNoticePayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: false,
                contentKind: .binaryFile,
                diffText: notice,
                displayNotice: notice
            )
        }

        let rawDiff = String(decoding: rawDiffData, as: UTF8.self)
        let isBinaryPatch = rawDiff.contains("\nBinary files ")
            || rawDiff.hasPrefix("Binary files ")
            || rawDiff.contains("\nGIT binary patch\n")
        if isBinaryPatch {
            let summaryNotice = "(바이너리 파일 변경 — 텍스트 Diff를 표시할 수 없습니다)"
            return singleNoticePayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: false,
                contentKind: .binaryFile,
                diffText: summaryNotice + "\n" + rawDiff,
                displayNotice: summaryNotice
            )
        }

        if rawDiff.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let emptyNotice = "(변경 diff 텍스트가 비어 있거나 바이너리 파일입니다)"
            return singleNoticePayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: false,
                contentKind: .emptyNoChanges,
                diffText: emptyNotice,
                displayNotice: emptyNotice
            )
        }

        let lineCounts = countDiffLines(rawDiff)
        let parsed = parseUnifiedDiffLines(rawDiff)
        let truncatedPreview = applyCharacterCap(rawDiff, alreadyTruncated: parsed.isTruncated)
        return DiffPreviewPayload(
            repoRoot: repoRoot,
            relativePath: relativePath,
            oldRelativePath: oldRelativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: false,
            contentKind: .unifiedDiff,
            diffText: truncatedPreview.text,
            parsedLines: parsed.lines,
            totalLineCount: parsed.totalLines,
            isTruncated: truncatedPreview.isTruncated,
            addedLines: lineCounts.added,
            deletedLines: lineCounts.deleted
        )
    }

    private static func buildReferencePreview(
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String,
        matchedSymbols: [String]
    ) -> DiffPreviewPayload {
        let blobOutcome = readImmutableBlob(repoRoot: repoRoot, ref: headRef, relativePath: relativePath)
        if let errorMessage = blobOutcome.errorMessage {
            return errorPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: nil,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                message: errorMessage
            )
        }
        guard let blobData = blobOutcome.data else {
            return errorPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: nil,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                message: "참조 파일 내용을 읽을 수 없습니다."
            )
        }
        if isBinaryData(blobData) {
            let notice = "(바이너리 파일은 텍스트 미리보기를 지원하지 않습니다)"
            return singleNoticePayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: nil,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                contentKind: .binaryFile,
                diffText: notice,
                displayNotice: notice
            )
        }

        let content = String(decoding: blobData, as: UTF8.self)
        let sourceLines = content.split(separator: "\n", omittingEmptySubsequences: false)
        let matchedLineNumbers = collectMatchedLineNumbers(in: sourceLines, matchedSymbols: matchedSymbols)
        let displayLines = buildReferenceDisplayLines(sourceLines: sourceLines, matchedLineNumbers: matchedLineNumbers)
        let truncatedPreview = applyCharacterCap(content, alreadyTruncated: sourceLines.count > maxPreviewLines)
        return DiffPreviewPayload(
            repoRoot: repoRoot,
            relativePath: relativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: true,
            contentKind: .referenceSource,
            diffText: truncatedPreview.text,
            parsedLines: displayLines,
            totalLineCount: sourceLines.count,
            isTruncated: truncatedPreview.isTruncated,
            matchedLineNumbers: matchedLineNumbers
        )
    }

    private static func collectMatchedLineNumbers(
        in sourceLines: [Substring],
        matchedSymbols: [String]
    ) -> [Int] {
        let cleanSymbols = normalizedMatchNeedles(matchedSymbols)
        guard !cleanSymbols.isEmpty else { return [] }
        var matchedNumbers: [Int] = []
        for (lineIndex, line) in sourceLines.enumerated() where cleanSymbols.contains(where: { line.contains($0) }) {
            matchedNumbers.append(lineIndex + 1)
        }
        return matchedNumbers
    }

    private static func buildReferenceDisplayLines(
        sourceLines: [Substring],
        matchedLineNumbers: [Int]
    ) -> [DiffDisplayLine] {
        let matchedSet = Set(matchedLineNumbers)
        let numberWidth = max(4, String(sourceLines.count).count)
        let cappedCount = min(sourceLines.count, maxPreviewLines)
        var displayLines: [DiffDisplayLine] = []
        displayLines.reserveCapacity(cappedCount)
        for lineIndex in 0..<cappedCount {
            let oneBasedLine = lineIndex + 1
            let clampedText = clampLineText(String(sourceLines[lineIndex]))
            let paddingCount = max(0, numberWidth - String(oneBasedLine).count)
            let label = String(repeating: " ", count: paddingCount) + String(oneBasedLine)
            displayLines.append(
                DiffDisplayLine(
                    id: oneBasedLine,
                    lineNumberLabel: label,
                    text: clampedText,
                    style: matchedSet.contains(oneBasedLine) ? .matchedReference : .normal
                )
            )
        }
        return displayLines
    }

    private static func applyCharacterCap(_ text: String, alreadyTruncated: Bool) -> (text: String, isTruncated: Bool) {
        guard text.count > maxPreviewChars else {
            return (text, alreadyTruncated)
        }
        let capped = String(text.prefix(maxPreviewChars))
            + "\n\n... (내장 미리보기 최대 160KB 도달 — 전체 확인은 P4Merge를 사용하세요)"
        return (capped, true)
    }

    private static func errorPreviewPayload(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String?,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        message: String
    ) -> DiffPreviewPayload {
        DiffPreviewPayload(
            repoRoot: repoRoot,
            relativePath: relativePath,
            oldRelativePath: oldRelativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: isReferenceOnly,
            diffText: "",
            errorMessage: message
        )
    }

    private static func singleNoticePayload(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String?,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        contentKind: DiffContentKind,
        diffText: String,
        displayNotice: String
    ) -> DiffPreviewPayload {
        DiffPreviewPayload(
            repoRoot: repoRoot,
            relativePath: relativePath,
            oldRelativePath: oldRelativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: isReferenceOnly,
            contentKind: contentKind,
            diffText: diffText,
            parsedLines: [DiffDisplayLine(id: 1, lineNumberLabel: "—", text: displayNotice, style: .normal)],
            totalLineCount: 1,
            isTruncated: false
        )
    }
}
