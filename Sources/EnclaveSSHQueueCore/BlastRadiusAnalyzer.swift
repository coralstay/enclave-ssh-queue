// ---
// title: BlastRadiusAnalyzer
// description: Git diff 수정 함수·심볼 추출 및 1-depth 참조 파일(폭발 반경) 역추적 분석기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-18'
// ---
// [왜] 파일 A의 특정 함수를 수정했을 때 파일명만 검색하면 그 함수를 호출하는 다른 파일 B를 놓칠 수 있다.
//   diff 헝크에서 수정된 함수·심볼을 직접 추출하고, 그 함수·파일을 직접 참조하는 1-depth 파일만 정확히 잘라 승인 버튼과 카드에 표시해야 한다.
// [동작] --no-optional-locks 읽기 전용 git diff -U0 헝크 범위와 소스 파일 상향 선언 탐색으로 수정된 함수·타입 심볼을 추출하고,
//   저장소 추적 파일 전체에서 수정 함수(단어 경계·호출/임포트 문맥)와 파일 경로를 1-depth로만 역추적한다(2-depth 전이 배제).
// [확인] Tests/EnclaveSSHQueueCoreTests에서 파일명 미언급 함수 호출자(1-depth 포함) 및 2-depth 차단 테스트로 검증한다.
// [한계] 동적 리플렉션·런타임 문자열 조합·저장소 외부 참조는 정적 분석 대상 밖이며, 바이너리·*.bak·512KiB 초과 파일은 제외한다.

import Foundation

public struct BlastRadiusReference: Codable, Equatable, Sendable {
    public let file: String
    public let matchedSymbols: [String]

    public init(file: String, matchedSymbols: [String]) {
        self.file = file
        self.matchedSymbols = matchedSymbols
    }
}

public struct BlastRadiusFileImpact: Codable, Equatable, Sendable {
    public let modifiedFile: String
    public let modifiedSymbols: [String]
    public let referencedBy: [String]
    public let references: [BlastRadiusReference]

    public init(
        modifiedFile: String,
        modifiedSymbols: [String] = [],
        referencedBy: [String] = [],
        references: [BlastRadiusReference] = []
    ) {
        self.modifiedFile = modifiedFile
        self.modifiedSymbols = modifiedSymbols
        self.referencedBy = referencedBy
        self.references = references
    }
}

public struct BlastRadiusReport: Codable, Equatable, Sendable {
    public let repoRoot: String
    public let scopeLabel: String
    public let baseRef: String
    public let headRef: String
    public let modifiedFiles: [String]
    public let modifiedSymbols: [String]
    public let referencingFiles: [String]
    public let impacts: [BlastRadiusFileImpact]
    public let workSlice: WorkSliceSummary
    public let truncated: Bool

    public init(
        repoRoot: String = "",
        scopeLabel: String = "",
        baseRef: String = "",
        headRef: String = "",
        modifiedFiles: [String] = [],
        modifiedSymbols: [String] = [],
        referencingFiles: [String] = [],
        impacts: [BlastRadiusFileImpact] = [],
        workSlice: WorkSliceSummary? = nil,
        truncated: Bool = false
    ) {
        self.repoRoot = repoRoot
        self.scopeLabel = scopeLabel
        self.baseRef = baseRef
        self.headRef = headRef
        self.modifiedFiles = modifiedFiles
        self.modifiedSymbols = modifiedSymbols
        self.referencingFiles = referencingFiles
        self.impacts = impacts
        self.workSlice = workSlice ?? ApprovalSlicePolicy.evaluate(
            modifiedFiles: modifiedFiles,
            impacts: impacts,
            maxModifiedFiles: BlastRadiusReport.defaultLargeModifiedFileThreshold
        )
        self.truncated = truncated
    }

    public static let defaultLargeModifiedFileThreshold = ApprovalSlicePolicy.defaultMaxModifiedFiles
    public static let defaultLargeReferencingFileThreshold = 15

    public var isEmpty: Bool {
        modifiedFiles.isEmpty
    }

    public var totalAffectedCount: Int {
        Set(modifiedFiles).union(referencingFiles).count
    }

    public var workTagBadge: String? {
        workSlice.primaryWorkTag?.badgeLabel
    }

    /// 3~5 file compression budget check (counts human-edited files separately from generated lockfiles/snapshots).
    public func isLargeChange(
        maxModifiedFiles: Int = BlastRadiusReport.defaultLargeModifiedFileThreshold,
        maxReferencingFiles: Int = BlastRadiusReport.defaultLargeReferencingFileThreshold
    ) -> Bool {
        let effectiveHumanCount = workSlice.humanModifiedFiles.isEmpty && !modifiedFiles.isEmpty
            ? modifiedFiles.count
            : workSlice.humanModifiedFiles.count
        let commitExceeded = workSlice.commits.contains { $0.humanFileCount > maxModifiedFiles }
        let allTaggedCompact = !workSlice.commits.isEmpty
            && workSlice.commits.allSatisfy { $0.workTag != nil && $0.humanFileCount <= maxModifiedFiles }
        let filesExceeded = commitExceeded || (!allTaggedCompact && effectiveHumanCount > maxModifiedFiles)
        return filesExceeded || referencingFiles.count > maxReferencingFiles
    }

    public var warningLabel: String? {
        guard isLargeChange() else { return nil }
        return "대규모 변경 주의 (수정 \(modifiedFiles.count) · 사람 \(workSlice.humanModifiedFiles.count)/\(BlastRadiusReport.defaultLargeModifiedFileThreshold) · 1-depth \(referencingFiles.count))"
    }

    /// Compact label embedded directly inside the approval button (e.g., "[업무] 1/3 · 수정 4 · 함수 3 · 1-depth 2").
    public var buttonBadge: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let tagPart = workTagBadge.map { "\($0) · " } ?? ""
        if !modifiedSymbols.isEmpty {
            return "\(tagPart)수정 \(modifiedFiles.count) · 함수 \(modifiedSymbols.count) · 1-depth \(referencingFiles.count)"
        }
        return "\(tagPart)수정 \(modifiedFiles.count) · 1-depth \(referencingFiles.count)"
    }

    /// Concise 1-line summary for outbox cards, pending-summary.md, and CLI output.
    public var summaryLine: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let suffix = truncated ? "+" : ""
        let tagPart = workTagBadge.map { "\($0) " } ?? ""
        let scope = scopeLabel.isEmpty ? "" : "[\(scopeLabel)] "
        let fnPart = modifiedSymbols.isEmpty ? "" : "(함수 \(modifiedSymbols.count)개)"
        return "\(tagPart)\(scope)수정 \(modifiedFiles.count)개\(fnPart) → 1-depth 참조 \(referencingFiles.count)\(suffix)개 (총 \(totalAffectedCount)\(suffix)개)"
    }
}

public enum BlastScope: String, Sendable {
    case auto
    case staged
    case unpushed
    case head
}

public enum BlastRadiusAnalyzer {
    private static let maxModifiedFilesToTrace = 128
    private static let maxSymbolsPerFile = 24
    private static let maxTrackedFilesToScan = 1_500
    private static let maxFileBytes = 512 * 1024
    private static let gitTimeoutSeconds: TimeInterval = 2.0

    private static let genericStemStoplist: Set<String> = [
        "main", "index", "readme", "license", "changelog", "security", "contributing",
        "init", "__init__", "mod", "lib", "app", "test", "tests", "spec", "config",
        "settings", "makefile", "dockerfile", "package", "setup", "types", "models",
        "utils", "helpers", "common", "constants", "errors", "client", "server", "cli",
    ]

    private static let genericSymbolStoplist: Set<String> = [
        "init", "deinit", "main", "body", "run", "get", "set", "new", "default",
        "test", "setup", "teardown", "open", "close", "start", "stop", "read", "write",
        "send", "load", "save", "build", "create", "delete", "update", "list", "count",
        "size", "name", "value", "type", "data", "error", "result", "state", "status",
        "tostring", "equals", "hashcode", "render", "format", "parse", "encode", "decode",
        "handle", "process", "execute", "apply", "verify", "check", "validate", "reset",
        "clear", "copy", "clone", "print", "debug", "info", "warn", "log", "help",
        "if", "else", "for", "while", "switch", "case", "guard", "return", "catch", "try",
    ]

    private static let codeExtensions: Set<String> = [
        "swift", "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "java", "kt", "kts",
        "go", "rs", "c", "cc", "cpp", "cxx", "h", "hpp", "rb", "sh", "zsh", "bash",
        "sql", "tf", "hcl", "proto", "graphql",
    ]

    private static let binaryExtensions: Set<String> = [
        "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "pdf", "zip", "tar",
        "gz", "bz2", "xz", "7z", "dmg", "pkg", "mp3", "mp4", "mov", "wav", "woff",
        "woff2", "ttf", "otf", "eot", "o", "a", "so", "dylib", "dll", "exe", "class",
        "jar", "war", "pyc", "sqlite", "db", "db-wal", "db-shm", "bin", "dat",
    ]

    /// Analyzes modified files + modified functions/symbols and reverse-traces 1-depth referencing files.
    public static func analyze(
        workingDirectory: String,
        commandSummary: String = "",
        isCommitSigning: Bool = false,
        scope: BlastScope = .auto,
        explicitWorkName: String? = nil,
        maxModifiedFiles: Int = BlastRadiusReport.defaultLargeModifiedFileThreshold
    ) -> BlastRadiusReport {
        guard !workingDirectory.isEmpty else { return BlastRadiusReport() }
        let expanded = (workingDirectory as NSString).expandingTildeInPath
        guard let repoRoot = gitTopLevel(at: expanded) else { return BlastRadiusReport() }

        let collected = collectModifiedFilesAndDiff(
            repoRoot: repoRoot,
            commandSummary: commandSummary,
            isCommitSigning: isCommitSigning,
            scope: scope
        )
        let filteredModified = Array(
            Set(collected.files.filter { !$0.isEmpty && !isIgnoredPath($0) })
                .sorted()
        )
        guard !filteredModified.isEmpty else {
            return BlastRadiusReport(
                repoRoot: repoRoot,
                scopeLabel: collected.scopeLabel,
                baseRef: collected.baseRef,
                headRef: collected.headRef
            )
        }

        let symbolsByFile = extractModifiedSymbols(diffText: collected.diffText, repoRoot: repoRoot)
        let tracked = listTrackedFiles(repoRoot: repoRoot)
        let sliceCommits = collectSliceCommits(
            repoRoot: repoRoot,
            baseRef: collected.baseRef,
            headRef: collected.headRef,
            maxModifiedFiles: maxModifiedFiles
        )
        let baseReport = computeReferences(
            repoRoot: repoRoot,
            scopeLabel: collected.scopeLabel,
            modifiedFiles: filteredModified,
            modifiedSymbolsByFile: symbolsByFile,
            candidateFiles: tracked
        )
        let sliceSummary = ApprovalSlicePolicy.evaluate(
            modifiedFiles: filteredModified,
            commits: sliceCommits,
            impacts: baseReport.impacts,
            explicitWorkName: explicitWorkName,
            maxModifiedFiles: maxModifiedFiles
        )
        return BlastRadiusReport(
            repoRoot: baseReport.repoRoot,
            scopeLabel: baseReport.scopeLabel,
            baseRef: collected.baseRef,
            headRef: collected.headRef,
            modifiedFiles: baseReport.modifiedFiles,
            modifiedSymbols: baseReport.modifiedSymbols,
            referencingFiles: baseReport.referencingFiles,
            impacts: baseReport.impacts,
            workSlice: sliceSummary,
            truncated: baseReport.truncated
        )
    }

    /// Parses unified `git diff -U0` output and locates enclosing function/method/type declarations
    /// for every changed hunk in each modified file. Pure/deterministic for unit testing.
    public static func extractModifiedSymbols(diffText: String, repoRoot: String) -> [String: [String]] {
        guard !diffText.isEmpty else { return [:] }
        let rootURL = URL(fileURLWithPath: repoRoot, isDirectory: true)
        var symbolsByFile: [String: Set<String>] = [:]
        var changedLineNumbersByFile: [String: [Int]] = [:]
        var currentFile = ""

        for rawLine in diffText.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            if line.hasPrefix("+++ b/") {
                currentFile = String(line.dropFirst("+++ b/".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                continue
            }
            if line.hasPrefix("+++ /dev/null") {
                currentFile = ""
                continue
            }
            guard !currentFile.isEmpty, !isIgnoredPath(currentFile) else { continue }

            if line.hasPrefix("@@ ") {
                if let (newStart, hunkContext) = parseHunkHeader(line) {
                    if newStart > 0 {
                        changedLineNumbersByFile[currentFile, default: []].append(newStart)
                    }
                    if let ctxSym = extractDeclarationSymbol(from: hunkContext) {
                        symbolsByFile[currentFile, default: []].insert(ctxSym)
                    }
                }
                continue
            }

            if (line.hasPrefix("+") && !line.hasPrefix("+++")) || (line.hasPrefix("-") && !line.hasPrefix("---")) {
                let codeLine = String(line.dropFirst())
                if let declSym = extractDeclarationSymbol(from: codeLine) {
                    symbolsByFile[currentFile, default: []].insert(declSym)
                }
            }
        }

        // For every modified code file, scan upward from each changed hunk line to capture enclosing function declarations.
        for (relPath, lineNumbers) in changedLineNumbersByFile {
            let ext = URL(fileURLWithPath: relPath).pathExtension.lowercased()
            guard codeExtensions.contains(ext) else { continue }
            let fileURL = rootURL.appendingPathComponent(relPath)
            guard let text = try? String(contentsOf: fileURL, encoding: .utf8) else { continue }
            let fileLines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
            let isPython = (ext == "py")

            for lineNum in lineNumbers {
                if let enclosing = findEnclosingSymbol(in: fileLines, aroundOneBasedLine: lineNum, isPython: isPython) {
                    symbolsByFile[relPath, default: []].insert(enclosing)
                }
            }
        }

        var result: [String: [String]] = [:]
        for (file, set) in symbolsByFile {
            let cleaned = set
                .filter { isUsefulSymbol($0) }
                .sorted()
                .prefix(maxSymbolsPerFile)
            if !cleaned.isEmpty {
                result[file] = Array(cleaned)
            }
        }
        return result
    }

    /// Pure 1-depth reference tracer: finds every candidate file that directly references
    /// any modified file path/name OR any modified function/symbol (strictly cut at 1-depth).
    public static func computeReferences(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]] = [:],
        candidateFiles: [String]
    ) -> BlastRadiusReport {
        let rootURL = URL(fileURLWithPath: repoRoot, isDirectory: true)
        let truncatedModified = modifiedFiles.count > maxModifiedFilesToTrace
        let targets = Array(modifiedFiles.prefix(maxModifiedFilesToTrace))

        struct TargetSpec {
            let file: String
            let fileExactTokens: [String]
            let fileWordTokens: [String]
            let modifiedSymbols: [String]
        }

        let targetSpecs: [TargetSpec] = targets.map { path in
            let tokens = referenceTokens(for: path)
            let syms = (modifiedSymbolsByFile[path] ?? []).filter { isUsefulSymbol($0) }
            return TargetSpec(
                file: path,
                fileExactTokens: tokens.exact,
                fileWordTokens: tokens.word,
                modifiedSymbols: syms
            )
        }

        let scannable = candidateFiles.filter { rel in
            !rel.isEmpty && !isIgnoredPath(rel) && !isLikelyBinary(rel)
        }
        let truncatedScan = scannable.count > maxTrackedFilesToScan
        let scanList = Array(scannable.prefix(maxTrackedFilesToScan))

        // Map: targetFile -> (referencerFile -> matched symbols/reasons)
        var refMatchesByTarget: [String: [String: Set<String>]] = [:]
        for t in targets { refMatchesByTarget[t] = [:] }

        let deadline = Date().addingTimeInterval(2.0)
        var timedOut = false

        for relPath in scanList {
            if Date() >= deadline {
                timedOut = true
                break
            }
            let fileURL = rootURL.appendingPathComponent(relPath)
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
                  let sizeNum = attrs[.size] as? NSNumber,
                  sizeNum.intValue > 0,
                  sizeNum.intValue <= maxFileBytes,
                  let data = try? Data(contentsOf: fileURL),
                  !data.prefix(1024).contains(0)
            else { continue }

            let content = String(decoding: data, as: UTF8.self)
            for spec in targetSpecs {
                if spec.file == relPath { continue }
                var matched: Set<String> = []

                // 1) Modified function/symbol 1-depth references (catches callers that never mention file A's name!)
                for sym in spec.modifiedSymbols {
                    if containsWholeWord(content, word: sym) {
                        matched.insert("\(sym)()")
                    }
                }
                // 2) File path / filename / unique module stem references
                for tok in spec.fileExactTokens where content.contains(tok) {
                    matched.insert(URL(fileURLWithPath: spec.file).lastPathComponent)
                    break
                }
                for stem in spec.fileWordTokens where containsWholeWord(content, word: stem) {
                    matched.insert(stem)
                }

                if !matched.isEmpty {
                    refMatchesByTarget[spec.file, default: [:]][relPath, default: []].formUnion(matched)
                }
            }
        }

        var allReferencers: Set<String> = []
        var allModifiedSymbols: Set<String> = []
        var impacts: [BlastRadiusFileImpact] = []
        for spec in targetSpecs {
            allModifiedSymbols.formUnion(spec.modifiedSymbols)
            let byFile = refMatchesByTarget[spec.file] ?? [:]
            let refs: [BlastRadiusReference] = byFile.keys.sorted().map { refFile in
                BlastRadiusReference(file: refFile, matchedSymbols: Array(byFile[refFile] ?? []).sorted())
            }
            let refFileList = refs.map(\.file)
            allReferencers.formUnion(refFileList)
            impacts.append(
                BlastRadiusFileImpact(
                    modifiedFile: spec.file,
                    modifiedSymbols: spec.modifiedSymbols,
                    referencedBy: refFileList,
                    references: refs
                )
            )
        }

        impacts.sort { lhs, rhs in
            if lhs.referencedBy.count != rhs.referencedBy.count {
                return lhs.referencedBy.count > rhs.referencedBy.count
            }
            return lhs.modifiedFile < rhs.modifiedFile
        }

        return BlastRadiusReport(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbols: Array(allModifiedSymbols).sorted(),
            referencingFiles: Array(allReferencers).sorted(),
            impacts: impacts,
            truncated: truncatedModified || truncatedScan || timedOut
        )
    }

    /// Extracts a function/method/type declaration symbol from a single line across Swift/Python/TS/JS/Java/Kotlin/Go/Rust/C/C++/Ruby/Shell.
    public static func extractDeclarationSymbol(from rawLine: String) -> String? {
        let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty,
              !trimmed.hasPrefix("//"),
              !trimmed.hasPrefix("#"),
              !trimmed.hasPrefix("*"),
              !trimmed.hasPrefix("/*")
        else { return nil }

        // Ordered multi-language declaration patterns capturing the symbol identifier in group 1.
        let patterns: [String] = [
            // Swift / Go: func name(...) or func (recv) name(...)
            #"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            // Python / Ruby: def name(...) / async def name(...)
            #"\b(?:async\s+)?def\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]*)\b"#,
            // Rust: fn name(...)
            #"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            // Kotlin: fun name(...)
            #"\bfun\s+(?:<[^>]*>\s*)?(?:[A-Za-z0-9_.]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
            // JS/TS: function name(...)
            #"\bfunction\s*\*?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            // JS/TS arrow / assigned function: export const name = (...) =>
            #"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>"#,
            // Shell: name() {
            #"^([A-Za-z_][A-Za-z0-9_-]*)\s*\(\)\s*\{"#,
            // Java / C# / C / C++ method/function header with modifier or return type
            #"^(?:(?:public|private|protected|internal|static|final|override|virtual|inline|extern|synchronized|async)\s+)+(?:[A-Za-z_][A-Za-z0-9_<>,\.\*\s\[\]?]+?\s+)([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
            // Type declarations (Swift/TS/Java/Kotlin/Rust/Python/Go): class/struct/enum/actor/protocol/interface/trait
            #"\b(?:class|struct|enum|actor|protocol|interface|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"#,
        ]

        for pattern in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern),
               let match = regex.firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
               match.numberOfRanges >= 2,
               let range = Range(match.range(at: 1), in: trimmed)
            {
                let sym = String(trimmed[range])
                if isUsefulSymbol(sym) {
                    return sym
                }
            }
        }
        return nil
    }

    /// Generates high-precision file/module reference tokens for a modified relative path.
    public static func referenceTokens(for relativePath: String) -> (exact: [String], word: [String]) {
        let url = URL(fileURLWithPath: relativePath)
        let filename = url.lastPathComponent
        let ext = url.pathExtension.lowercased()
        let stem = ext.isEmpty ? filename : String(filename.dropLast(ext.count + 1))
        let lowerStem = stem.lowercased()

        var exact: [String] = []
        if relativePath.contains("/") {
            exact.append(relativePath)
        }
        if !genericStemStoplist.contains(lowerStem) || !relativePath.contains("/") {
            if filename.count >= 4 {
                exact.append(filename)
            }
        }

        var word: [String] = []
        if codeExtensions.contains(ext),
           stem.count >= 4,
           !genericStemStoplist.contains(lowerStem)
        {
            word.append(stem)
        }
        return (Array(Set(exact)), Array(Set(word)))
    }

    private static func isUsefulSymbol(_ symbol: String) -> Bool {
        guard symbol.count >= 4 else { return false }
        return !genericSymbolStoplist.contains(symbol.lowercased())
    }

    private static func parseHunkHeader(_ line: String) -> (newStart: Int, context: String)? {
        // Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@ [optional context]
        let pattern = #"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
              match.numberOfRanges >= 3,
              let startRange = Range(match.range(at: 1), in: line),
              let ctxRange = Range(match.range(at: 2), in: line),
              let startNum = Int(line[startRange])
        else { return nil }
        return (startNum, String(line[ctxRange]).trimmingCharacters(in: .whitespaces))
    }

    private static func findEnclosingSymbol(in lines: [String], aroundOneBasedLine: Int, isPython: Bool) -> String? {
        guard !lines.isEmpty else { return nil }
        let startIdx = min(max(0, aroundOneBasedLine - 1), lines.count - 1)
        let targetIndent = leadingSpaces(lines[startIdx])
        let minIdx = max(0, startIdx - 120)

        for idx in stride(from: startIdx, through: minIdx, by: -1) {
            let line = lines[idx]
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if isPython && idx < startIdx {
                let ind = leadingSpaces(line)
                if ind >= targetIndent && !trimmed.hasPrefix("def ") && !trimmed.hasPrefix("async def ") && !trimmed.hasPrefix("class ") {
                    continue
                }
            }
            if let sym = extractDeclarationSymbol(from: line) {
                return sym
            }
        }
        return nil
    }

    private static func leadingSpaces(_ line: String) -> Int {
        var count = 0
        for ch in line {
            if ch == " " { count += 1 }
            else if ch == "\t" { count += 4 }
            else { break }
        }
        return count
    }

    private static func containsWholeWord(_ haystack: String, word: String) -> Bool {
        var searchRange = haystack.startIndex..<haystack.endIndex
        while let range = haystack.range(of: word, range: searchRange) {
            let leftOK: Bool
            if range.lowerBound == haystack.startIndex {
                leftOK = true
            } else {
                let prev = haystack[haystack.index(before: range.lowerBound)]
                leftOK = !isIdentifierChar(prev)
            }
            let rightOK: Bool
            if range.upperBound == haystack.endIndex {
                rightOK = true
            } else {
                let next = haystack[range.upperBound]
                rightOK = !isIdentifierChar(next)
            }
            if leftOK && rightOK {
                return true
            }
            searchRange = range.upperBound..<haystack.endIndex
        }
        return false
    }

    private static func isIdentifierChar(_ c: Character) -> Bool {
        c.isLetter || c.isNumber || c == "_"
    }

    private static func isIgnoredPath(_ relPath: String) -> Bool {
        let lower = relPath.lowercased()
        if lower.hasSuffix(".bak") || lower.contains(".bak-") { return true }
        if lower.hasPrefix(".build/") || lower.hasPrefix("node_modules/") || lower.hasPrefix(".venv/") { return true }
        return false
    }

    private static func isLikelyBinary(_ relPath: String) -> Bool {
        let ext = URL(fileURLWithPath: relPath).pathExtension.lowercased()
        return binaryExtensions.contains(ext)
    }

    private static func gitTopLevel(at dir: String) -> String? {
        guard let out = runGit(args: ["--no-optional-locks", "-C", dir, "rev-parse", "--show-toplevel"]) else {
            return nil
        }
        let trimmed = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func collectSliceCommits(
        repoRoot: String,
        baseRef: String,
        headRef: String,
        maxModifiedFiles: Int
    ) -> [SliceCommitInfo] {
        guard headRef != DiffViewerLauncher.stagedHeadSentinel, !headRef.isEmpty else {
            return []
        }
        let rangeSpec = baseRef.isEmpty ? "-n 1 \(headRef)" : "\(baseRef)..\(headRef)"
        let gitArgs: [String]
        if baseRef.isEmpty {
            gitArgs = ["--no-optional-locks", "-C", repoRoot, "log", "-n", "1", "--format=%h%x1f%s", "--name-only", headRef]
        } else {
            gitArgs = ["--no-optional-locks", "-C", repoRoot, "log", "--reverse", "--format=%h%x1f%s", "--name-only", rangeSpec]
        }
        guard let out = runGit(args: gitArgs), !out.isEmpty else { return [] }

        var commits: [SliceCommitInfo] = []
        var curSHA = ""
        var curSubject = ""
        var curFiles: [String] = []

        func flushCurrent() {
            guard !curSHA.isEmpty else { return }
            let uniqueFiles = Array(Set(curFiles.filter { !$0.isEmpty && !isIgnoredPath($0) })).sorted()
            let genCount = uniqueFiles.filter { ApprovalSlicePolicy.isGeneratedPath($0) }.count
            let humanCount = uniqueFiles.count - genCount
            commits.append(
                SliceCommitInfo(
                    shortSHA: curSHA,
                    subject: curSubject,
                    workTag: ApprovalSlicePolicy.parseWorkSliceTag(from: curSubject),
                    files: uniqueFiles,
                    humanFileCount: humanCount,
                    generatedFileCount: genCount,
                    exceedsBudget: humanCount > max(1, maxModifiedFiles)
                )
            )
            curSHA = ""
            curSubject = ""
            curFiles = []
        }

        for rawLine in out.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }
            if line.contains("\u{1F}") {
                flushCurrent()
                let parts = line.split(separator: "\u{1F}", maxSplits: 1, omittingEmptySubsequences: false)
                curSHA = parts.first.map(String.init) ?? ""
                curSubject = parts.count > 1 ? String(parts[1]) : ""
            } else if !curSHA.isEmpty {
                curFiles.append(line)
            }
        }
        flushCurrent()
        return commits
    }

    private struct CollectedDiffScope {
        let scopeLabel: String
        let baseRef: String
        let headRef: String
        let files: [String]
        let diffText: String
    }

    private static func collectModifiedFilesAndDiff(
        repoRoot: String,
        commandSummary: String,
        isCommitSigning: Bool,
        scope: BlastScope = .auto
    ) -> CollectedDiffScope {
        if scope == .staged {
            if let staged = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--cached", "--name-only"]) {
                let list = splitLines(staged)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--cached", "-U0"]) ?? ""
                    return CollectedDiffScope(
                        scopeLabel: "커밋 스테이지",
                        baseRef: "HEAD",
                        headRef: DiffViewerLauncher.stagedHeadSentinel,
                        files: list,
                        diffText: diff
                    )
                }
            }
            return CollectedDiffScope(scopeLabel: "커밋 스테이지", baseRef: "HEAD", headRef: DiffViewerLauncher.stagedHeadSentinel, files: [], diffText: "")
        }
        if scope == .head {
            if let headFiles = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--pretty=", "--name-only", "HEAD"]) {
                let list = splitLines(headFiles)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--format=", "-U0", "HEAD"]) ?? ""
                    let hasParent = runGit(args: ["--no-optional-locks", "-C", repoRoot, "rev-parse", "--verify", "HEAD~1"]) != nil
                    return CollectedDiffScope(
                        scopeLabel: "최신 커밋",
                        baseRef: hasParent ? "HEAD~1" : "",
                        headRef: "HEAD",
                        files: list,
                        diffText: diff
                    )
                }
            }
            return CollectedDiffScope(scopeLabel: "최신 커밋", baseRef: "", headRef: "HEAD", files: [], diffText: "")
        }
        if scope == .unpushed {
            if let unpushed = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--name-only", "@{u}..HEAD"]) {
                let list = splitLines(unpushed)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "-U0", "@{u}..HEAD"]) ?? ""
                    return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: "@{u}", headRef: "HEAD", files: list, diffText: diff)
                }
            }
            if let vsMain = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--name-only", "origin/main..HEAD"]) {
                let list = splitLines(vsMain)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "-U0", "origin/main..HEAD"]) ?? ""
                    return CollectedDiffScope(scopeLabel: "브랜치 변경", baseRef: "origin/main", headRef: "HEAD", files: list, diffText: diff)
                }
            }
            return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: "", headRef: "HEAD", files: [], diffText: "")
        }

        let lowerCmd = commandSummary.lowercased()
        let wantsStaged = isCommitSigning || lowerCmd.contains("commit")

        if wantsStaged {
            if let staged = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--cached", "--name-only"]) {
                let list = splitLines(staged)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--cached", "-U0"]) ?? ""
                    return CollectedDiffScope(
                        scopeLabel: "커밋 스테이지",
                        baseRef: "HEAD",
                        headRef: DiffViewerLauncher.stagedHeadSentinel,
                        files: list,
                        diffText: diff
                    )
                }
            }
            if let headFiles = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--pretty=", "--name-only", "HEAD"]) {
                let list = splitLines(headFiles)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--format=", "-U0", "HEAD"]) ?? ""
                    let hasParent = runGit(args: ["--no-optional-locks", "-C", repoRoot, "rev-parse", "--verify", "HEAD~1"]) != nil
                    return CollectedDiffScope(
                        scopeLabel: "최신 커밋",
                        baseRef: hasParent ? "HEAD~1" : "",
                        headRef: "HEAD",
                        files: list,
                        diffText: diff
                    )
                }
            }
        } else {
            if let unpushed = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--name-only", "@{u}..HEAD"]) {
                let list = splitLines(unpushed)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "-U0", "@{u}..HEAD"]) ?? ""
                    return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: "@{u}", headRef: "HEAD", files: list, diffText: diff)
                }
            }
            if let vsMain = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--name-only", "origin/main..HEAD"]) {
                let list = splitLines(vsMain)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "-U0", "origin/main..HEAD"]) ?? ""
                    return CollectedDiffScope(scopeLabel: "브랜치 변경", baseRef: "origin/main", headRef: "HEAD", files: list, diffText: diff)
                }
            }
            if let headFiles = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--pretty=", "--name-only", "HEAD"]) {
                let list = splitLines(headFiles)
                if !list.isEmpty {
                    let diff = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--format=", "-U0", "HEAD"]) ?? ""
                    let hasParent = runGit(args: ["--no-optional-locks", "-C", repoRoot, "rev-parse", "--verify", "HEAD~1"]) != nil
                    return CollectedDiffScope(
                        scopeLabel: "최신 커밋",
                        baseRef: hasParent ? "HEAD~1" : "",
                        headRef: "HEAD",
                        files: list,
                        diffText: diff
                    )
                }
            }
        }
        return CollectedDiffScope(scopeLabel: "", baseRef: "", headRef: "", files: [], diffText: "")
    }

    private static func listTrackedFiles(repoRoot: String) -> [String] {
        guard let out = runGit(args: ["--no-optional-locks", "-C", repoRoot, "ls-files"]) else {
            return []
        }
        return splitLines(out)
    }

    private static func splitLines(_ text: String) -> [String] {
        text.split(separator: "\n", omittingEmptySubsequences: true)
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private final class LockedDataBox: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()

        func set(_ newData: Data) {
            lock.lock()
            data = newData
            lock.unlock()
        }

        func get() -> Data {
            lock.lock()
            defer { lock.unlock() }
            return data
        }
    }

    private static func runGit(args: [String]) -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        proc.arguments = args
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return nil
        }

        // Drain stdout concurrently on a dedicated high-priority reader thread so diffs >64 KiB
        // never deadlock the macOS pipe buffer AND never starve behind .utility background work.
        let box = LockedDataBox()
        let readDone = DispatchSemaphore(value: 0)
        let readerQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.git-pipe-reader", qos: .userInitiated)
        readerQueue.async {
            box.set(outPipe.fileHandleForReading.readDataToEndOfFile())
            readDone.signal()
        }

        let deadline = Date().addingTimeInterval(gitTimeoutSeconds)
        while proc.isRunning && Date() < deadline {
            usleep(5_000)
        }
        if proc.isRunning {
            proc.terminate()
            proc.waitUntilExit()
            return nil
        }
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        guard readDone.wait(timeout: .now() + 2.0) == .success else { return nil }
        return String(decoding: box.get(), as: UTF8.self)
    }
}
