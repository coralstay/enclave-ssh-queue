// ---
// title: DiffViewerLineParser
// description: Unified Diff 라인 수 계산·사전 파싱·헝크 줄 번호 추적·심볼 위치 탐색 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Unified Diff 줄 파싱, 헝크 헤더 해석, 긴 줄 절단, 바이너리 판별, 참조 파일 첫 매칭 줄 탐색을
//   DiffViewerPreview에서 분리해 각 순수 파싱 함수를 독립적으로 유지한다.
// [동작] @@ 헝크 줄 번호 기준으로 추가·삭제·컨텍스트 라인을 파싱하고 3,000줄·1,500자 상한을 적용한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 Diff 라인 파싱·클램핑 테스트로 검증한다.
// [한계] NUL 바이트 검사는 선두 8KiB를 기준으로 바이너리 여부를 판정한다.

import Foundation

extension DiffViewerLauncher {
    /// Lightweight helper that locates the first 1-based line matching any symbol in a reference file
    /// without building a full `DiffPreviewPayload`.
    public static func firstMatchedLine(
        repoRoot: String,
        relativePath: String,
        headRef: String,
        matchedSymbols: [String]
    ) -> Int? {
        guard !matchedSymbols.isEmpty else { return nil }
        guard (try? validateRelativePath(relativePath, inside: repoRoot)) != nil else { return nil }
        guard (try? validateGitRef(headRef)) != nil else { return nil }
        guard let blob = readImmutableBlob(repoRoot: repoRoot, ref: headRef, relativePath: relativePath).data else {
            return nil
        }
        guard !isBinaryData(blob) else { return nil }
        let cleanSymbols = normalizedMatchNeedles(matchedSymbols)
        guard !cleanSymbols.isEmpty else { return nil }
        let text = String(decoding: blob, as: UTF8.self)
        return findFirstMatchingLineNumber(in: text, needles: cleanSymbols)
    }

    /// Counts added and deleted lines accurately inside unified diff hunks (correctly counts deleted `---` and added `++x`).
    public static func countDiffLines(_ diffText: String) -> (added: Int, deleted: Int) {
        var addedCount = 0
        var deletedCount = 0
        var isInsideHunk = false
        for rawLine in diffText.split(separator: "\n", omittingEmptySubsequences: false) {
            if rawLine.hasPrefix("diff --git ") {
                isInsideHunk = false
                continue
            }
            if rawLine.hasPrefix("@@ ") {
                isInsideHunk = true
                continue
            }
            guard isInsideHunk else { continue }
            if rawLine.hasPrefix("+") {
                addedCount += 1
            } else if rawLine.hasPrefix("-") {
                deletedCount += 1
            }
        }
        return (addedCount, deletedCount)
    }

    /// Pre-parses unified diff text into bounded `[DiffDisplayLine]` with real new-file line numbers from `@@` headers.
    public static func parseUnifiedDiffLines(
        _ diffText: String
    ) -> (lines: [DiffDisplayLine], totalLines: Int, isTruncated: Bool) {
        let rawLines = diffText.split(separator: "\n", omittingEmptySubsequences: false)
        let totalLineCount = rawLines.count
        let visibleLimit = min(totalLineCount, maxPreviewLines)
        var parsedLines: [DiffDisplayLine] = []
        parsedLines.reserveCapacity(visibleLimit)

        var isInsideHunk = false
        var newLineNumber = 0
        var oldLineNumber = 0

        for lineIndex in 0..<visibleLimit {
            let displayLine = parseSingleDiffLine(
                id: lineIndex + 1,
                lineText: String(rawLines[lineIndex]),
                isInsideHunk: &isInsideHunk,
                oldLineNumber: &oldLineNumber,
                newLineNumber: &newLineNumber
            )
            parsedLines.append(displayLine)
        }
        return (parsedLines, totalLineCount, totalLineCount > maxPreviewLines)
    }

    internal static func clampLineText(_ raw: String) -> String {
        guard raw.count > maxLineDisplayChars else { return raw }
        let omittedCount = raw.count - maxLineDisplayChars
        return String(raw.prefix(maxLineDisplayChars)) + " … (+\(omittedCount)자 생략)"
    }

    internal static func isBinaryData(_ data: Data) -> Bool {
        data.prefix(binaryCheckBytes).contains(0)
    }

    internal static func normalizedMatchNeedles(_ matchedSymbols: [String]) -> [String] {
        matchedSymbols.compactMap { rawSymbol -> String? in
            let cleaned = rawSymbol.hasSuffix("()") ? String(rawSymbol.dropLast(2)) : rawSymbol
            return cleaned.isEmpty ? nil : cleaned
        }
    }

    private static func findFirstMatchingLineNumber(in text: String, needles: [String]) -> Int? {
        var lineNumber = 1
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if needles.contains(where: { line.contains($0) }) {
                return lineNumber
            }
            lineNumber += 1
        }
        return nil
    }

    private static func parseSingleDiffLine(
        id: Int,
        lineText: String,
        isInsideHunk: inout Bool,
        oldLineNumber: inout Int,
        newLineNumber: inout Int
    ) -> DiffDisplayLine {
        let clampedText = clampLineText(lineText)
        if lineText.hasPrefix("diff --git ") {
            isInsideHunk = false
            return DiffDisplayLine(id: id, lineNumberLabel: "HDR", text: clampedText, style: .fileHeader)
        }
        if lineText.hasPrefix("@@ ") {
            isInsideHunk = true
            if let hunkStarts = parseHunkStarts(lineText) {
                oldLineNumber = hunkStarts.oldStart
                newLineNumber = hunkStarts.newStart
            }
            return DiffDisplayLine(id: id, lineNumberLabel: " @@ ", text: clampedText, style: .hunkHeader)
        }
        if !isInsideHunk {
            let style: DiffLineStyle = (lineText.hasPrefix("+++ ") || lineText.hasPrefix("--- "))
                ? .fileHeader
                : .normal
            return DiffDisplayLine(id: id, lineNumberLabel: "    ", text: clampedText, style: style)
        }
        if lineText.hasPrefix("+") {
            let label = String(format: "%4d", newLineNumber)
            newLineNumber += 1
            return DiffDisplayLine(id: id, lineNumberLabel: label, text: clampedText, style: .added)
        }
        if lineText.hasPrefix("-") {
            let label = String(format: "-%3d", oldLineNumber)
            oldLineNumber += 1
            return DiffDisplayLine(id: id, lineNumberLabel: label, text: clampedText, style: .deleted)
        }
        if lineText.hasPrefix("\\ ") {
            return DiffDisplayLine(id: id, lineNumberLabel: "    ", text: clampedText, style: .normal)
        }
        let label = String(format: "%4d", newLineNumber)
        oldLineNumber += 1
        newLineNumber += 1
        return DiffDisplayLine(id: id, lineNumberLabel: label, text: clampedText, style: .normal)
    }

    private static func parseHunkStarts(_ hunkHeader: String) -> (oldStart: Int, newStart: Int)? {
        let parts = hunkHeader.split(separator: " ")
        guard parts.count >= 3 else { return nil }
        let oldToken = parts[1].dropFirst()
        let newToken = parts[2].dropFirst()
        let oldStart = Int(oldToken.split(separator: ",").first ?? "") ?? 1
        let newStart = Int(newToken.split(separator: ",").first ?? "") ?? 1
        return (oldStart, newStart)
    }
}
