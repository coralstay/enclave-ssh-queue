// ---
// title: BlastRadiusSymbolExtractor
// description: Unified Diff 헝크 상태 머신·다국어 선언 정규식·상위 함수 역탐색 심볼 추출 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Diff 본문의 위조 헤더(++ /dev/null 등)를 무시하면서 수정·삭제된 함수와 선언 심볼을
//   12개 언어에서 안전하게 추출하는 파서를 BlastRadiusAnalyzer에서 독립 모듈로 분리한다.
// [동작] 헝크 줄 수 카운터로 헤더·본문 상태를 구분하고 강제 언래핑 없는 선형 정규식과 상위 줄 스캔으로 심볼을 수집한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 다국어 선언 추출·삭제 함수·헝크 위조 방지 테스트로 검증한다.
// [한계] 줄 단위 정적 정규식 매칭이므로 여러 줄에 걸친 비표준 선언이나 매크로 생성 심볼은 누락될 수 있다.

import Foundation

private enum BlastRadiusSymbolPatterns {
    static let hunkHeaderRegex: NSRegularExpression? = {
        try? NSRegularExpression(pattern: #"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$"#)
    }()

    static let declarationRegexes: [NSRegularExpression] = {
        let patterns: [String] = [
            #"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            #"\b(?:async\s+)?def\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]*)\b"#,
            #"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            #"\bfun\s+(?:<[^>]*>\s*)?(?:[A-Za-z0-9_.]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
            #"\bfunction\s*\*?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            #"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>"#,
            #"^([A-Za-z_][A-Za-z0-9_-]*)\s*\(\)\s*\{"#,
            #"^(?:(?:public|private|protected|internal|static|final|override|virtual|inline|extern|synchronized|async)\s+)+(?:[A-Za-z_][A-Za-z0-9_<>,\.\*\[\]?]*\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
            #"\b(?:class|struct|enum|actor|protocol|interface|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"#,
        ]
        return patterns.compactMap { try? NSRegularExpression(pattern: $0) }
    }()
}

private struct DiffHunkHeader {
    let oldCount: Int
    let newStart: Int
    let newCount: Int
    let context: String
}

private struct DiffSymbolParserState {
    var symbolsByFile: [String: Set<String>] = [:]
    var changedLineNumbersByFile: [String: [Int]] = [:]
    var addedLinesByFile: [String: Int] = [:]
    var deletedLinesByFile: [String: Int] = [:]
    var isInHeader = true
    var oldRemaining = 0
    var newRemaining = 0
    var pendingOldFile = ""
    var currentFile = ""
    var currentIsDeleted = false

    mutating func processLine(_ line: String) {
        if line.hasPrefix("diff --git ") {
            resetForNextFile()
            return
        }
        if isInHeader, consumeDiffHeaderLine(line) {
            return
        }
        if (isInHeader || (oldRemaining == 0 && newRemaining == 0)), line.hasPrefix("@@ ") {
            consumeHunkHeaderLine(line)
            return
        }
        guard !isInHeader else { return }
        consumeHunkBodyLine(line)
    }

    private mutating func resetForNextFile() {
        isInHeader = true
        oldRemaining = 0
        newRemaining = 0
        pendingOldFile = ""
        currentFile = ""
        currentIsDeleted = false
    }

    private mutating func consumeDiffHeaderLine(_ line: String) -> Bool {
        if line.hasPrefix("--- a/") {
            pendingOldFile = BlastRadiusAnalyzer.stripDiffHeaderPath(String(line.dropFirst("--- a/".count)))
            return true
        }
        if line.hasPrefix("--- \"a/") {
            pendingOldFile = BlastRadiusAnalyzer.unquoteGitHeaderPath(
                String(line.dropFirst("--- ".count)),
                expectedPrefix: "a/"
            )
            return true
        }
        if line.hasPrefix("+++ b/") {
            let candidate = BlastRadiusAnalyzer.stripDiffHeaderPath(String(line.dropFirst("+++ b/".count)))
            currentFile = BlastRadiusAnalyzer.isStrictBakPath(candidate) ? "" : candidate
            currentIsDeleted = false
            return true
        }
        if line.hasPrefix("+++ \"b/") {
            let candidate = BlastRadiusAnalyzer.unquoteGitHeaderPath(
                String(line.dropFirst("+++ ".count)),
                expectedPrefix: "b/"
            )
            currentFile = BlastRadiusAnalyzer.isStrictBakPath(candidate) ? "" : candidate
            currentIsDeleted = false
            return true
        }
        if line.hasPrefix("+++ /dev/null") {
            currentFile = BlastRadiusAnalyzer.isStrictBakPath(pendingOldFile) ? "" : pendingOldFile
            currentIsDeleted = true
            return true
        }
        return false
    }

    private mutating func consumeHunkHeaderLine(_ line: String) {
        guard let hunk = BlastRadiusAnalyzer.parseHunkHeader(line) else { return }
        isInHeader = false
        oldRemaining = hunk.oldCount
        newRemaining = hunk.newCount
        guard !currentFile.isEmpty else { return }
        if !currentIsDeleted && hunk.newStart > 0 {
            changedLineNumbersByFile[currentFile, default: []].append(hunk.newStart)
        }
        if let contextSymbol = BlastRadiusAnalyzer.extractDeclarationSymbol(from: hunk.context) {
            symbolsByFile[currentFile, default: []].insert(contextSymbol)
        }
    }

    private mutating func consumeHunkBodyLine(_ line: String) {
        if line.hasPrefix("\\ ") { return }
        if line.hasPrefix("+") {
            if newRemaining > 0 { newRemaining -= 1 }
            if !currentFile.isEmpty {
                addedLinesByFile[currentFile, default: 0] += 1
            }
            recordDeclarationIfPresent(from: String(line.dropFirst()))
        } else if line.hasPrefix("-") {
            if oldRemaining > 0 { oldRemaining -= 1 }
            if !currentFile.isEmpty {
                deletedLinesByFile[currentFile, default: 0] += 1
            }
            recordDeclarationIfPresent(from: String(line.dropFirst()))
        } else if line.hasPrefix(" ") || line.isEmpty {
            if oldRemaining > 0 { oldRemaining -= 1 }
            if newRemaining > 0 { newRemaining -= 1 }
        }
    }

    private mutating func recordDeclarationIfPresent(from codeLine: String) {
        guard !currentFile.isEmpty,
              let declarationSymbol = BlastRadiusAnalyzer.extractDeclarationSymbol(from: codeLine)
        else { return }
        symbolsByFile[currentFile, default: []].insert(declarationSymbol)
    }
}

internal struct ExtractedDiffSymbols {
    let symbolsByFile: [String: [String]]
    let changedLineNumbersByFile: [String: [Int]]
    let addedLinesByFile: [String: Int]
    let deletedLinesByFile: [String: Int]
}

extension BlastRadiusAnalyzer {
    /// Parses unified `git diff -U0` output safely with hunk-state tracking (immune to `++ /dev/null` or
    /// `++ b/../../etc/passwd` body spoofing) and extracts symbols for modified AND deleted files.
    public static func extractModifiedSymbols(
        diffText: String,
        repoRoot: String,
        headRef: String = "",
        preloadedBlobs: [String: String]? = nil
    ) -> [String: [String]] {
        extractModifiedSymbolsAndLines(
            diffText: diffText,
            repoRoot: repoRoot,
            headRef: headRef,
            preloadedBlobs: preloadedBlobs
        ).symbolsByFile
    }

    internal static func extractModifiedSymbolsAndLines(
        diffText: String,
        repoRoot: String,
        headRef: String = "",
        preloadedBlobs: [String: String]? = nil
    ) -> ExtractedDiffSymbols {
        guard !diffText.isEmpty else {
            return ExtractedDiffSymbols(
                symbolsByFile: [:],
                changedLineNumbersByFile: [:],
                addedLinesByFile: [:],
                deletedLinesByFile: [:]
            )
        }
        var parserState = DiffSymbolParserState()
        for rawLine in diffText.split(separator: "\n", omittingEmptySubsequences: false) {
            parserState.processLine(String(rawLine))
        }

        appendEnclosingSymbols(
            changedLineNumbersByFile: parserState.changedLineNumbersByFile,
            repoRoot: repoRoot,
            headRef: headRef,
            preloadedBlobs: preloadedBlobs,
            into: &parserState.symbolsByFile
        )

        var symbolsByFile: [String: [String]] = [:]
        for (file, rawSymbols) in parserState.symbolsByFile {
            let cleanedSymbols = rawSymbols
                .filter { isUsefulSymbol($0) }
                .sorted()
                .prefix(maxSymbolsPerFile)
            if !cleanedSymbols.isEmpty {
                symbolsByFile[file] = Array(cleanedSymbols)
            }
        }
        return ExtractedDiffSymbols(
            symbolsByFile: symbolsByFile,
            changedLineNumbersByFile: parserState.changedLineNumbersByFile,
            addedLinesByFile: parserState.addedLinesByFile,
            deletedLinesByFile: parserState.deletedLinesByFile
        )
    }

    /// Extracts a function/method/type declaration symbol from a single line across 12 languages.
    /// Uses precompiled linear regexes and caps line length at 512 chars to prevent ReDoS.
    public static func extractDeclarationSymbol(from rawLine: String) -> String? {
        let trimmedFull = rawLine.trimmingCharacters(in: .whitespaces)
        guard !trimmedFull.isEmpty,
              !trimmedFull.hasPrefix("//"),
              !trimmedFull.hasPrefix("#"),
              !trimmedFull.hasPrefix("*"),
              !trimmedFull.hasPrefix("/*")
        else { return nil }

        let trimmed = trimmedFull.count > 512 ? String(trimmedFull.prefix(512)) : trimmedFull
        let nsRange = NSRange(trimmed.startIndex..., in: trimmed)

        for regex in BlastRadiusSymbolPatterns.declarationRegexes {
            guard let match = regex.firstMatch(in: trimmed, range: nsRange),
                  match.numberOfRanges >= 2,
                  let captureRange = Range(match.range(at: 1), in: trimmed)
            else { continue }
            let symbol = String(trimmed[captureRange])
            if isUsefulSymbol(symbol) {
                return symbol
            }
        }
        return nil
    }

    private static func appendEnclosingSymbols(
        changedLineNumbersByFile: [String: [Int]],
        repoRoot: String,
        headRef: String,
        preloadedBlobs: [String: String]?,
        into symbolsByFile: inout [String: Set<String>]
    ) {
        for (relativePath, lineNumbers) in changedLineNumbersByFile {
            let fileExtension = URL(fileURLWithPath: relativePath).pathExtension.lowercased()
            guard codeExtensions.contains(fileExtension), !isStrictBakPath(relativePath) else { continue }
            guard let sourceText = preloadedBlobs?[relativePath]
                ?? readSourceTextSafely(repoRoot: repoRoot, headRef: headRef, relativePath: relativePath)
            else { continue }

            let fileLines = sourceText.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
            let isPythonFile = (fileExtension == "py")
            collectEnclosingSymbols(
                fileLines: fileLines,
                lineNumbers: lineNumbers,
                isPythonFile: isPythonFile,
                into: &symbolsByFile[relativePath, default: []]
            )
        }
    }

    private static func collectEnclosingSymbols(
        fileLines: [String],
        lineNumbers: [Int],
        isPythonFile: Bool,
        into symbolSet: inout Set<String>
    ) {
        for lineNumber in lineNumbers {
            if let enclosing = findEnclosingSymbol(in: fileLines, aroundOneBasedLine: lineNumber, isPython: isPythonFile) {
                symbolSet.insert(enclosing)
            }
        }
    }

    fileprivate static func parseHunkHeader(_ line: String) -> DiffHunkHeader? {
        guard let regex = BlastRadiusSymbolPatterns.hunkHeaderRegex else { return nil }
        let nsRange = NSRange(line.startIndex..., in: line)
        guard let match = regex.firstMatch(in: line, range: nsRange),
              match.numberOfRanges >= 6,
              let newStartRange = Range(match.range(at: 3), in: line),
              let contextRange = Range(match.range(at: 5), in: line),
              let newStart = Int(line[newStartRange])
        else { return nil }

        let oldCount = parseOptionalRegexInt(match.range(at: 2), in: line) ?? 1
        let newCount = parseOptionalRegexInt(match.range(at: 4), in: line) ?? 1
        let context = String(line[contextRange]).trimmingCharacters(in: .whitespaces)
        return DiffHunkHeader(oldCount: oldCount, newStart: newStart, newCount: newCount, context: context)
    }

    private static func parseOptionalRegexInt(_ range: NSRange, in text: String) -> Int? {
        guard range.location != NSNotFound, let swiftRange = Range(range, in: text) else {
            return nil
        }
        return Int(text[swiftRange])
    }

    fileprivate static func stripDiffHeaderPath(_ raw: String) -> String {
        raw.hasSuffix("\t") ? String(raw.dropLast()) : raw
    }

    fileprivate static func unquoteGitHeaderPath(_ raw: String, expectedPrefix: String) -> String {
        var cleaned = stripDiffHeaderPath(raw)
        if cleaned.hasPrefix("\"") && cleaned.hasSuffix("\"") && cleaned.count >= 2 {
            cleaned = String(cleaned.dropFirst().dropLast())
        }
        if cleaned.hasPrefix(expectedPrefix) {
            cleaned = String(cleaned.dropFirst(expectedPrefix.count))
        }
        return cleaned
    }

    private static func findEnclosingSymbol(in lines: [String], aroundOneBasedLine: Int, isPython: Bool) -> String? {
        guard !lines.isEmpty else { return nil }
        let startIndex = min(max(0, aroundOneBasedLine - 1), lines.count - 1)
        let targetIndent = leadingSpaces(lines[startIndex])
        let minIndex = max(0, startIndex - 120)

        for index in stride(from: startIndex, through: minIndex, by: -1) {
            let line = lines[index]
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if isPython && index < startIndex && shouldSkipPythonEnclosingLine(line, trimmed: trimmed, targetIndent: targetIndent) {
                continue
            }
            if let symbol = extractDeclarationSymbol(from: line) {
                return symbol
            }
        }
        return nil
    }

    private static func shouldSkipPythonEnclosingLine(_ line: String, trimmed: String, targetIndent: Int) -> Bool {
        let indent = leadingSpaces(line)
        let isPythonDecl = trimmed.hasPrefix("def ") || trimmed.hasPrefix("async def ") || trimmed.hasPrefix("class ")
        return indent >= targetIndent && !isPythonDecl
    }

    private static func leadingSpaces(_ line: String) -> Int {
        var spaceCount = 0
        for character in line {
            if character == " " {
                spaceCount += 1
            } else if character == "\t" {
                spaceCount += 4
            } else {
                break
            }
        }
        return spaceCount
    }
}
