// ---
// title: DiffViewerLauncher
// description: 불변 Git 스냅샷 추출·경로/심볼릭링크/옵션주입 차단·사전 파싱 Diff 미리보기 및 외부 뷰어 실행기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 승인 팝오버에서 수정 파일·1-depth 참조 파일을 클릭해 검사할 때 작업 트리 변조(TOCTOU), 심볼릭 링크 탈출,
//   Git 외부 diff·옵션 주입, /usr/bin/open 활성 확장자 실행, Neovim 모델라인·AppleScript 문자열 주입을 원천 차단해야 한다.
// [동작] 검증된 커밋/인덱스 해시에서 하드닝된 git 환경으로 불변 바이너리 안전 스냅샷(mkdtemp 0700→0500, 파일 0400)을 생성하고,
//   내장 뷰어용 사전 파싱 줄(최대 3,000줄)과 Visual Studio Code·iTerm2+Neovim(on run argv)·TextEdit(-e) 실행 명령을 구성한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 보안·TOCTOU·경계·동시성 테스트로 검증한다.
// [한계] 외부 GUI 앱 실행(Visual Studio Code·iTerm2)은 호스트 macOS에 해당 도구 설치와 자동화 권한이 필요하다.

import Darwin
import Foundation

public enum FileViewerMode: String, Codable, CaseIterable, Equatable, Identifiable, Sendable {
    case builtinDiff = "builtin"
    case vscode = "vscode"
    case itermNvim = "iterm-nvim"
    case systemDefault = "system"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .builtinDiff: return "내장 Diff"
        case .vscode: return "VS Code"
        case .itermNvim: return "iTerm2 + nvim"
        case .systemDefault: return "기본 텍스트 앱"
        }
    }

    public var shortBadge: String {
        switch self {
        case .builtinDiff: return "내장 Diff"
        case .vscode: return "VS Code"
        case .itermNvim: return "iTerm+nvim"
        case .systemDefault: return "텍스트 앱"
        }
    }
}

public enum DiffContentKind: String, Codable, Equatable, Sendable {
    case unifiedDiff
    case referenceSource
    case binaryFile
    case emptyNoChanges
}

public enum DiffLineStyle: String, Codable, Equatable, Sendable {
    case normal
    case added
    case deleted
    case hunkHeader
    case fileHeader
    case matchedReference
}

public struct DiffDisplayLine: Equatable, Identifiable, Sendable {
    public let id: Int
    public let lineNumberLabel: String
    public let text: String
    public let style: DiffLineStyle

    public init(id: Int, lineNumberLabel: String, text: String, style: DiffLineStyle) {
        self.id = id
        self.lineNumberLabel = lineNumberLabel
        self.text = text
        self.style = style
    }
}

public struct DiffPreviewPayload: Equatable, Identifiable, Sendable {
    public let requestID: UUID
    public let repoRoot: String
    public let relativePath: String
    public let oldRelativePath: String?
    public let baseRef: String
    public let headRef: String
    public let isReferenceOnly: Bool
    public let contentKind: DiffContentKind
    public let diffText: String
    public let parsedLines: [DiffDisplayLine]
    public let totalLineCount: Int
    public let isTruncated: Bool
    public let addedLines: Int
    public let deletedLines: Int
    public let matchedLineNumbers: [Int]
    public let errorMessage: String?

    public var id: String {
        "\(requestID.uuidString)::\(repoRoot)::\(relativePath)::\(baseRef)::\(headRef)::\(isReferenceOnly ? "ref" : "mod")"
    }

    public init(
        requestID: UUID = UUID(),
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        contentKind: DiffContentKind = .unifiedDiff,
        diffText: String,
        parsedLines: [DiffDisplayLine] = [],
        totalLineCount: Int = 0,
        isTruncated: Bool = false,
        addedLines: Int = 0,
        deletedLines: Int = 0,
        matchedLineNumbers: [Int] = [],
        errorMessage: String? = nil
    ) {
        self.requestID = requestID
        self.repoRoot = repoRoot
        self.relativePath = relativePath
        self.oldRelativePath = oldRelativePath
        self.baseRef = baseRef
        self.headRef = headRef
        self.isReferenceOnly = isReferenceOnly
        self.contentKind = contentKind
        self.diffText = diffText
        self.parsedLines = parsedLines
        self.totalLineCount = totalLineCount
        self.isTruncated = isTruncated
        self.addedLines = addedLines
        self.deletedLines = deletedLines
        self.matchedLineNumbers = matchedLineNumbers
        self.errorMessage = errorMessage
    }

    public var firstMatchedLine: Int? {
        matchedLineNumbers.first
    }
}

public struct ViewerLaunchCommand: Equatable, Sendable {
    public let executablePath: String
    public let arguments: [String]
    public let summary: String

    public init(executablePath: String, arguments: [String], summary: String) {
        self.executablePath = executablePath
        self.arguments = arguments
        self.summary = summary
    }
}

public enum DiffViewerError: Error, Equatable, LocalizedError {
    case invalidRepositoryRoot
    case invalidGitRef(String)
    case pathEscapesRepository(String)
    case toolNotFound(String)
    case snapshotFailed(String)
    case launchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidRepositoryRoot:
            return "유효한 Git 저장소 경로가 아닙니다."
        case let .invalidGitRef(ref):
            return "안전하지 않은 Git 참조(ref)를 차단했습니다: \(ref)"
        case let .pathEscapesRepository(path):
            return "저장소 경계를 벗어나는 파일 경로를 차단했습니다: \(path)"
        case let .toolNotFound(tool):
            return "외부 뷰어 도구 '\(tool)'를 찾을 수 없습니다. 내장 Diff 뷰어를 사용하거나 도구를 설치하세요."
        case let .snapshotFailed(detail):
            return "불변 스냅샷 생성 실패: \(detail)"
        case let .launchFailed(detail):
            return "외부 뷰어 실행 실패: \(detail)"
        }
    }
}

public enum DiffViewerLauncher {
    public static let stagedHeadSentinel = "__STAGED__"
    public static let maxPreviewChars = 160_000
    public static let maxPreviewLines = 3_000
    public static let maxLineDisplayChars = 1_500
    public static let maxGitDiffBytes = 4 * 1024 * 1024
    public static let maxGitBlobBytes = 8 * 1024 * 1024
    private static let binaryCheckBytes = 8_192

    private static let dangerousGitEnvKeys: Set<String> = [
        "GIT_EXTERNAL_DIFF",
        "GIT_TEXTCONV",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_PAGER",
    ]

    private static let iTermNvimAppleScript = """
    on run argv
        set targetCmd to item 1 of argv
        tell application "iTerm2"
            activate
            if (count of windows) = 0 then
                create window with default profile command targetCmd
            else
                tell current window
                    create tab with default profile command targetCmd
                end tell
            end if
        end tell
    end run
    """

    /// Validates that a Git ref cannot inject options (`--output=...`), whitespace, control characters, or pathspec tricks.
    public static func validateGitRef(_ ref: String) throws {
        guard !ref.isEmpty, ref != stagedHeadSentinel else { return }
        if ref.hasPrefix("-") {
            throw DiffViewerError.invalidGitRef(ref)
        }
        if containsControlOrUnsafeLineBreak(ref) {
            throw DiffViewerError.invalidGitRef(ref)
        }
        if ref.rangeOfCharacter(from: .whitespacesAndNewlines) != nil {
            throw DiffViewerError.invalidGitRef(ref)
        }
        if ref.contains("..") || ref.contains(":") || ref.contains("\\") || ref.contains("\0") {
            throw DiffViewerError.invalidGitRef(ref)
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-~^@{}")
        guard ref.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            throw DiffViewerError.invalidGitRef(ref)
        }
    }

    /// Validates that `relativePath` is strictly confined inside `repoRoot` with zero traversal,
    /// zero control chars, and zero symlink escape (even for dangling symlinks or nonexistent files under symlink dirs).
    public static func validateRelativePath(_ relativePath: String, inside repoRoot: String) throws -> URL {
        guard !repoRoot.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw DiffViewerError.invalidRepositoryRoot
        }
        guard !relativePath.isEmpty else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        // Reject leading/trailing whitespace, control characters, NUL, backslash, or absolute/trailing slash paths.
        if relativePath.first?.isWhitespace == true || relativePath.last?.isWhitespace == true {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        if containsControlOrUnsafeLineBreak(relativePath) || relativePath.contains("\\") {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        if relativePath.hasPrefix("/") || relativePath.hasSuffix("/") {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }

        let segments = relativePath.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !segments.isEmpty else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        for seg in segments {
            if seg.isEmpty || seg == "." || seg == ".." {
                throw DiffViewerError.pathEscapesRepository(relativePath)
            }
        }

        let rootURL = URL(fileURLWithPath: repoRoot, isDirectory: true).resolvingSymlinksInPath().standardizedFileURL
        let rootPrefix = rootURL.path.hasSuffix("/") ? rootURL.path : (rootURL.path + "/")

        // Walk every prefix component with lstat() so dangling symlinks AND nonexistent children inside symlinked dirs
        // are caught deterministically (even when FileManager.fileExists returns false).
        var cursorURL = rootURL
        for seg in segments {
            cursorURL = cursorURL.appendingPathComponent(seg)
            var st = stat()
            if lstat(cursorURL.path, &st) == 0 {
                let isSymlink = (st.st_mode & S_IFMT) == S_IFLNK
                if isSymlink {
                    guard let resolvedTarget = resolveSymlinkTarget(at: cursorURL, parentDirectory: cursorURL.deletingLastPathComponent()) else {
                        throw DiffViewerError.pathEscapesRepository(relativePath)
                    }
                    let resolvedPath = resolvedTarget.path
                    guard resolvedPath == rootURL.path || resolvedPath.hasPrefix(rootPrefix) else {
                        throw DiffViewerError.pathEscapesRepository(relativePath)
                    }
                } else {
                    let resolvedPath = cursorURL.resolvingSymlinksInPath().standardizedFileURL.path
                    guard resolvedPath == rootURL.path || resolvedPath.hasPrefix(rootPrefix) else {
                        throw DiffViewerError.pathEscapesRepository(relativePath)
                    }
                }
            }
        }

        let candidate = rootURL.appendingPathComponent(relativePath).standardizedFileURL
        guard candidate.path.hasPrefix(rootPrefix) else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        return candidate
    }

    private static func resolveSymlinkTarget(at linkURL: URL, parentDirectory: URL) -> URL? {
        guard let dest = try? FileManager.default.destinationOfSymbolicLink(atPath: linkURL.path) else {
            return nil
        }
        let targetURL: URL
        if dest.hasPrefix("/") {
            targetURL = URL(fileURLWithPath: dest)
        } else {
            targetURL = parentDirectory.appendingPathComponent(dest)
        }
        // Resolve symlinks on deepest existing ancestor + append remaining components.
        return resolveDeepestExisting(targetURL).standardizedFileURL
    }

    private static func resolveDeepestExisting(_ url: URL) -> URL {
        var current = url.standardizedFileURL
        var tail: [String] = []
        while !FileManager.default.fileExists(atPath: current.path) {
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            tail.append(current.lastPathComponent)
            current = parent
        }
        var resolved = current.resolvingSymlinksInPath().standardizedFileURL
        for comp in tail.reversed() {
            resolved = resolved.appendingPathComponent(comp)
        }
        return resolved
    }

    /// POSIX single-quote escaping (`'` -> `'\''`). Safe against all shell metacharacters (`$`, `` ` ``, `;`, spaces).
    public static func shellSingleQuote(_ raw: String) -> String {
        "'" + raw.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Escapes a string for embedding inside an AppleScript double-quoted literal.
    public static func appleScriptEscape(_ raw: String) -> String {
        var out = raw.replacingOccurrences(of: "\\", with: "\\\\")
        out = out.replacingOccurrences(of: "\"", with: "\\\"")
        out = out.replacingOccurrences(of: "\n", with: "\\n")
        out = out.replacingOccurrences(of: "\r", with: "\\r")
        return out
    }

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
        var lineNum = 1
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            for sym in cleanSymbols where line.contains(sym) {
                return lineNum
            }
            lineNum += 1
        }
        return nil
    }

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
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly,
                diffText: "",
                errorMessage: error.localizedDescription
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

        let diffRes = fetchUnifiedDiff(
            repoRoot: repoRoot,
            relativePath: relativePath,
            oldRelativePath: oldRelativePath,
            baseRef: baseRef,
            headRef: headRef
        )
        switch diffRes {
        case let .failure(err):
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: false,
                diffText: "",
                errorMessage: err.localizedDescription
            )
        case let .success(rawDiffData):
            if isBinaryData(rawDiffData) {
                let notice = "(바이너리 파일은 텍스트 Diff를 표시할 수 없습니다)"
                return DiffPreviewPayload(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    oldRelativePath: oldRelativePath,
                    baseRef: baseRef,
                    headRef: headRef,
                    isReferenceOnly: false,
                    contentKind: .binaryFile,
                    diffText: notice,
                    parsedLines: [DiffDisplayLine(id: 1, lineNumberLabel: "—", text: notice, style: .normal)],
                    totalLineCount: 1,
                    isTruncated: false
                )
            }
            let rawDiff = String(decoding: rawDiffData, as: UTF8.self)
            let isBinaryPatch = rawDiff.contains("\nBinary files ")
                || rawDiff.hasPrefix("Binary files ")
                || rawDiff.contains("\nGIT binary patch\n")
            if isBinaryPatch {
                let notice = "(바이너리 파일 변경 — 텍스트 Diff를 표시할 수 없습니다)\n" + rawDiff
                return DiffPreviewPayload(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    oldRelativePath: oldRelativePath,
                    baseRef: baseRef,
                    headRef: headRef,
                    isReferenceOnly: false,
                    contentKind: .binaryFile,
                    diffText: notice,
                    parsedLines: [DiffDisplayLine(id: 1, lineNumberLabel: "—", text: "(바이너리 파일 변경 — 텍스트 Diff를 표시할 수 없습니다)", style: .normal)],
                    totalLineCount: 1,
                    isTruncated: false
                )
            }
            let trimmedDiff = rawDiff.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedDiff.isEmpty {
                let notice = "(변경 diff 텍스트가 비어 있거나 바이너리 파일입니다)"
                return DiffPreviewPayload(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    oldRelativePath: oldRelativePath,
                    baseRef: baseRef,
                    headRef: headRef,
                    isReferenceOnly: false,
                    contentKind: .emptyNoChanges,
                    diffText: notice,
                    parsedLines: [DiffDisplayLine(id: 1, lineNumberLabel: "—", text: notice, style: .normal)],
                    totalLineCount: 1,
                    isTruncated: false
                )
            }

            let counts = countDiffLines(rawDiff)
            let parsed = parseUnifiedDiffLines(rawDiff)
            var displayText = rawDiff
            var truncated = parsed.isTruncated
            if displayText.count > maxPreviewChars {
                displayText = String(displayText.prefix(maxPreviewChars))
                    + "\n\n... (내장 미리보기 최대 160KB 도달 — 전체 확인은 VS Code 또는 iTerm2+nvim을 사용하세요)"
                truncated = true
            }
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: false,
                contentKind: .unifiedDiff,
                diffText: displayText,
                parsedLines: parsed.lines,
                totalLineCount: parsed.totalLines,
                isTruncated: truncated,
                addedLines: counts.added,
                deletedLines: counts.deleted
            )
        }
    }

    private static func buildReferencePreview(
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String,
        matchedSymbols: [String]
    ) -> DiffPreviewPayload {
        let blobOutcome = readImmutableBlob(repoRoot: repoRoot, ref: headRef, relativePath: relativePath)
        if let err = blobOutcome.errorMessage {
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                diffText: "",
                errorMessage: err
            )
        }
        guard let blob = blobOutcome.data else {
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                diffText: "",
                errorMessage: "참조 파일 내용을 읽을 수 없습니다."
            )
        }
        if isBinaryData(blob) {
            let notice = "(바이너리 파일은 텍스트 미리보기를 지원하지 않습니다)"
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                contentKind: .binaryFile,
                diffText: notice,
                parsedLines: [DiffDisplayLine(id: 1, lineNumberLabel: "—", text: notice, style: .normal)],
                totalLineCount: 1,
                isTruncated: false
            )
        }

        let content = String(decoding: blob, as: UTF8.self)
        let lines = content.split(separator: "\n", omittingEmptySubsequences: false)
        let cleanSymbols = normalizedMatchNeedles(matchedSymbols)
        var matchedLines: [Int] = []
        if !cleanSymbols.isEmpty {
            for (idx, line) in lines.enumerated() {
                for sym in cleanSymbols where line.contains(sym) {
                    matchedLines.append(idx + 1)
                    break
                }
            }
        }
        let matchedSet = Set(matchedLines)
        let width = max(4, String(lines.count).count)
        let cappedCount = min(lines.count, maxPreviewLines)
        var displayLines: [DiffDisplayLine] = []
        displayLines.reserveCapacity(cappedCount)
        for idx in 0..<cappedCount {
            let oneBased = idx + 1
            let rawLine = String(lines[idx])
            let clamped = clampLineText(rawLine)
            let label = String(repeating: " ", count: max(0, width - String(oneBased).count)) + String(oneBased)
            displayLines.append(
                DiffDisplayLine(
                    id: oneBased,
                    lineNumberLabel: label,
                    text: clamped,
                    style: matchedSet.contains(oneBased) ? .matchedReference : .normal
                )
            )
        }
        var truncated = lines.count > maxPreviewLines
        var previewText = content
        if previewText.count > maxPreviewChars {
            previewText = String(previewText.prefix(maxPreviewChars))
                + "\n\n... (내장 미리보기 최대 160KB 도달 — 전체 확인은 VS Code 또는 iTerm2+nvim을 사용하세요)"
            truncated = true
        }
        return DiffPreviewPayload(
            repoRoot: repoRoot,
            relativePath: relativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: true,
            contentKind: .referenceSource,
            diffText: previewText,
            parsedLines: displayLines,
            totalLineCount: lines.count,
            isTruncated: truncated,
            matchedLineNumbers: matchedLines
        )
    }

    /// Creates isolated, owner-only (`0700` -> sealed `0500`), atomic `mkdtemp()` snapshots with `0400` read-only files
    /// directly from Git objects (raw `Data`, zero working-tree TOCTOU fallback, zero binary corruption).
    public static func prepareImmutableSnapshots(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool = false,
        forceTextExtension: Bool = false
    ) throws -> (snapshotDir: URL, beforeURL: URL, afterURL: URL) {
        _ = try validateRelativePath(relativePath, inside: repoRoot)
        if let oldPath = oldRelativePath {
            _ = try validateRelativePath(oldPath, inside: repoRoot)
        }
        try validateGitRef(baseRef)
        try validateGitRef(headRef)

        cleanupStaleSnapshots()

        let baseRoot = try ensurePrivateSnapshotBaseDirectory()
        let snapDir = try createAtomicPrivateSubdirectory(inside: baseRoot)

        do {
            let rawBaseName = URL(fileURLWithPath: relativePath).lastPathComponent
            let safeBase = sanitizeSnapshotBasename(rawBaseName, forceTextExtension: forceTextExtension)

            let beforeData: Data
            let afterData: Data
            if isReferenceOnly {
                beforeData = Data()
                let outcome = readImmutableBlob(repoRoot: repoRoot, ref: headRef, relativePath: relativePath)
                if let err = outcome.errorMessage {
                    throw DiffViewerError.snapshotFailed(err)
                }
                guard let content = outcome.data else {
                    throw DiffViewerError.snapshotFailed("참조 파일의 불변 Git 스냅샷을 찾을 수 없습니다: \(relativePath)")
                }
                afterData = content
            } else {
                let beforePath = oldRelativePath ?? relativePath
                if baseRef.isEmpty {
                    beforeData = Data()
                } else {
                    beforeData = try readCommitBlobOrEmptyIfAbsent(
                        repoRoot: repoRoot,
                        ref: baseRef,
                        relativePath: beforePath
                    )
                }

                if headRef == stagedHeadSentinel {
                    afterData = try readIndexBlobOrEmptyIfAbsent(
                        repoRoot: repoRoot,
                        relativePath: relativePath
                    )
                } else if !headRef.isEmpty {
                    afterData = try readCommitBlobOrEmptyIfAbsent(
                        repoRoot: repoRoot,
                        ref: headRef,
                        relativePath: relativePath
                    )
                } else {
                    throw DiffViewerError.snapshotFailed("비교할 Git 기준 커밋(headRef)이 비어 있습니다.")
                }
            }

            let beforeURL = snapDir.appendingPathComponent("BEFORE_\(safeBase)")
            let afterURL = snapDir.appendingPathComponent("AFTER_\(safeBase)")
            try writeReadOnlySnapshotAtomically(data: beforeData, to: beforeURL)
            try writeReadOnlySnapshotAtomically(data: afterData, to: afterURL)
            // Seal directory to 0500 (read + traverse only; prevents accidental sibling writes).
            _ = chmod(snapDir.path, 0o500)
            return (snapDir, beforeURL, afterURL)
        } catch {
            removeSnapshotDirectory(snapDir)
            throw error
        }
    }

    /// Removes stale temporary snapshot directories older than `maxAgeSeconds` (or beyond `maxKeep` newest).
    public static func cleanupStaleSnapshots(maxAgeSeconds: TimeInterval = 3600, maxKeep: Int = 32) {
        let baseRoot = snapshotBaseDirectoryURL()
        var st = stat()
        guard lstat(baseRoot.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid()
        else { return }

        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: baseRoot,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return }

        let now = Date()
        var surviving: [(URL, Date)] = []
        for url in entries where url.lastPathComponent.hasPrefix("diff-") {
            let mtime = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            if now.timeIntervalSince(mtime) > maxAgeSeconds {
                removeSnapshotDirectory(url)
            } else {
                surviving.append((url, mtime))
            }
        }
        if surviving.count > maxKeep {
            let sorted = surviving.sorted { $0.1 > $1.1 }
            for (oldURL, _) in sorted.dropFirst(maxKeep) {
                removeSnapshotDirectory(oldURL)
            }
        }
    }

    /// Pure command builder for external diff/file viewers (unit-testable without launching external apps).
    /// Enforces absolute local file URLs, zero control chars, `--clean -n -M --cmd 'set nomodeline noexrc' --` for Neovim,
    /// `on run argv` for AppleScript, and `/usr/bin/open -e` (TextEdit plain text) for `.systemDefault`.
    public static func buildExternalCommand(
        mode: FileViewerMode,
        beforeURL: URL?,
        afterURL: URL,
        lineNumber: Int? = nil,
        toolResolver: (String) -> String? = DiffViewerLauncher.resolveExecutable(named:)
    ) throws -> ViewerLaunchCommand {
        try validateExternalFileURL(afterURL)
        if let beforeURL {
            try validateExternalFileURL(beforeURL)
        }

        switch mode {
        case .builtinDiff:
            throw DiffViewerError.launchFailed("내장 Diff 모드는 외부 실행 명령을 사용하지 않습니다.")

        case .vscode:
            guard let codeBin = toolResolver("code") else {
                throw DiffViewerError.toolNotFound("code (Visual Studio Code CLI)")
            }
            if let beforeURL {
                return ViewerLaunchCommand(
                    executablePath: codeBin,
                    arguments: ["--reuse-window", "--diff", beforeURL.path, afterURL.path],
                    summary: "VS Code Diff (\(afterURL.lastPathComponent))"
                )
            }
            if let line = lineNumber, line > 0 {
                return ViewerLaunchCommand(
                    executablePath: codeBin,
                    arguments: ["--reuse-window", "--goto", "\(afterURL.path):\(line)"],
                    summary: "VS Code (\(afterURL.lastPathComponent):\(line))"
                )
            }
            return ViewerLaunchCommand(
                executablePath: codeBin,
                arguments: ["--reuse-window", afterURL.path],
                summary: "VS Code (\(afterURL.lastPathComponent))"
            )

        case .itermNvim:
            guard let nvimBin = toolResolver("nvim") else {
                throw DiffViewerError.toolNotFound("nvim (Neovim)")
            }
            let hardenedFlags = "--clean -n -M --cmd 'set nomodeline noexrc'"
            let shellCmd: String
            if let beforeURL {
                shellCmd = "\(shellSingleQuote(nvimBin)) \(hardenedFlags) -d -R -- \(shellSingleQuote(beforeURL.path)) \(shellSingleQuote(afterURL.path))"
            } else if let line = lineNumber, line > 0 {
                shellCmd = "\(shellSingleQuote(nvimBin)) \(hardenedFlags) -R +\(line) -- \(shellSingleQuote(afterURL.path))"
            } else {
                shellCmd = "\(shellSingleQuote(nvimBin)) \(hardenedFlags) -R -- \(shellSingleQuote(afterURL.path))"
            }
            // Use static `on run argv` so zero untrusted text is ever interpolated into AppleScript source.
            return ViewerLaunchCommand(
                executablePath: "/usr/bin/osascript",
                arguments: ["-e", iTermNvimAppleScript, "--", shellCmd],
                summary: "iTerm2 + nvim (\(afterURL.lastPathComponent))"
            )

        case .systemDefault:
            // Strictly `-e` (TextEdit plain text) to prevent macOS LaunchServices from executing
            // `.terminal`, `.command`, `.workflow`, `.webloc`, or `.pkg` files.
            return ViewerLaunchCommand(
                executablePath: "/usr/bin/open",
                arguments: ["-e", afterURL.path],
                summary: "기본 텍스트 편집기 (\(afterURL.lastPathComponent))"
            )
        }
    }

    /// Launches the requested external viewer with immutable `0400` Git snapshots (even for 1-depth reference files).
    /// Cleans up temporary snapshots on failure and drains `stderr` off-thread to prevent pipe deadlocks.
    public static func launchExternal(
        mode: FileViewerMode,
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String? = nil,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        matchedLine: Int? = nil,
        toolResolver: (String) -> String? = DiffViewerLauncher.resolveExecutable(named:)
    ) -> Result<String, DiffViewerError> {
        var createdSnapshotDir: URL?
        do {
            let forceTextExt = (mode == .systemDefault)
            let snaps = try prepareImmutableSnapshots(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly,
                forceTextExtension: forceTextExt
            )
            createdSnapshotDir = snaps.snapshotDir

            let beforeArg: URL? = isReferenceOnly ? nil : snaps.beforeURL
            let command = try buildExternalCommand(
                mode: mode,
                beforeURL: beforeArg,
                afterURL: snaps.afterURL,
                lineNumber: isReferenceOnly ? matchedLine : nil,
                toolResolver: toolResolver
            )

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: command.executablePath)
            proc.arguments = command.arguments
            proc.standardOutput = FileHandle.nullDevice
            let errPipe = Pipe()
            proc.standardError = errPipe

            let errBox = LockedDataBox()
            let errDone = DispatchSemaphore(value: 0)
            DispatchQueue.global(qos: .utility).async {
                let data = readBounded(handle: errPipe.fileHandleForReading, maxBytes: 65_536)
                errBox.set(data)
                errDone.signal()
            }

            try proc.run()

            let deadline = Date().addingTimeInterval(4.0)
            while proc.isRunning && Date() < deadline {
                usleep(10_000)
            }
            if proc.isRunning {
                proc.terminate()
                let killDeadline = Date().addingTimeInterval(0.2)
                while proc.isRunning && Date() < killDeadline {
                    usleep(10_000)
                }
                if proc.isRunning {
                    _ = kill(proc.processIdentifier, SIGKILL)
                }
                proc.waitUntilExit()
                _ = errDone.wait(timeout: .now() + 0.5)
                if let dir = createdSnapshotDir { removeSnapshotDirectory(dir) }
                return .failure(.launchFailed("\(command.summary) 실행 시간이 4초를 초과했습니다."))
            }
            proc.waitUntilExit()
            _ = errDone.wait(timeout: .now() + 1.0)
            if proc.terminationStatus != 0 {
                let errText = String(decoding: errBox.get(), as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if let dir = createdSnapshotDir { removeSnapshotDirectory(dir) }
                return .failure(.launchFailed(errText.isEmpty ? "exit \(proc.terminationStatus)" : errText))
            }
            return .success(command.summary)
        } catch let err as DiffViewerError {
            if let dir = createdSnapshotDir { removeSnapshotDirectory(dir) }
            return .failure(err)
        } catch {
            if let dir = createdSnapshotDir { removeSnapshotDirectory(dir) }
            return .failure(.launchFailed(error.localizedDescription))
        }
    }

    /// Resolves a CLI binary strictly to an existing regular executable file (rejects directories,
    /// relative PATH entries like `.`, and unsafe tool names containing `/` or `..`).
    public static func resolveExecutable(named name: String) -> String? {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        guard !name.isEmpty,
              !name.hasPrefix("."),
              name.unicodeScalars.allSatisfy({ allowed.contains($0) })
        else { return nil }

        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var candidates: [String] = [
            "\(home)/githubs/bin/\(name)",
            "\(home)/.local/bin/\(name)",
            "/opt/homebrew/bin/\(name)",
            "/usr/local/bin/\(name)",
            "/usr/bin/\(name)",
        ]
        if name == "code" {
            candidates.append("/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code")
            candidates.append("\(home)/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code")
        }
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for dir in pathEnv.split(separator: ":").map(String.init) where dir.hasPrefix("/") {
                let clean = dir.hasSuffix("/") ? String(dir.dropLast()) : dir
                candidates.append("\(clean)/\(name)")
            }
        }
        var seen: Set<String> = []
        for path in candidates where seen.insert(path).inserted {
            if isExecutableRegularFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    // MARK: - Diff Parsing & Counting

    /// Counts added and deleted lines accurately inside unified diff hunks (correctly counts deleted `---` and added `++x`).
    public static func countDiffLines(_ diffText: String) -> (added: Int, deleted: Int) {
        var added = 0
        var deleted = 0
        var inHunk = false
        for rawLine in diffText.split(separator: "\n", omittingEmptySubsequences: false) {
            if rawLine.hasPrefix("diff --git ") {
                inHunk = false
                continue
            }
            if rawLine.hasPrefix("@@ ") {
                inHunk = true
                continue
            }
            guard inHunk else { continue }
            if rawLine.hasPrefix("+") {
                added += 1
            } else if rawLine.hasPrefix("-") {
                deleted += 1
            } else if rawLine.hasPrefix("\\ ") {
                continue
            }
        }
        return (added, deleted)
    }

    /// Pre-parses unified diff text into bounded `[DiffDisplayLine]` with real new-file line numbers from `@@` headers.
    public static func parseUnifiedDiffLines(_ diffText: String) -> (lines: [DiffDisplayLine], totalLines: Int, isTruncated: Bool) {
        let rawLines = diffText.split(separator: "\n", omittingEmptySubsequences: false)
        let total = rawLines.count
        let limit = min(total, maxPreviewLines)
        var result: [DiffDisplayLine] = []
        result.reserveCapacity(limit)

        var inHunk = false
        var newLineNum = 0
        var oldLineNum = 0

        for idx in 0..<limit {
            let line = String(rawLines[idx])
            let clamped = clampLineText(line)
            if line.hasPrefix("diff --git ") {
                inHunk = false
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: "HDR", text: clamped, style: .fileHeader))
                continue
            }
            if line.hasPrefix("@@ ") {
                inHunk = true
                if let parsed = parseHunkStarts(line) {
                    oldLineNum = parsed.oldStart
                    newLineNum = parsed.newStart
                }
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: " @@ ", text: clamped, style: .hunkHeader))
                continue
            }
            if !inHunk {
                let style: DiffLineStyle = (line.hasPrefix("+++ ") || line.hasPrefix("--- ")) ? .fileHeader : .normal
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: "    ", text: clamped, style: style))
                continue
            }
            if line.hasPrefix("+") {
                let label = String(format: "%4d", newLineNum)
                newLineNum += 1
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: label, text: clamped, style: .added))
            } else if line.hasPrefix("-") {
                let label = String(format: "-%3d", oldLineNum)
                oldLineNum += 1
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: label, text: clamped, style: .deleted))
            } else if line.hasPrefix("\\ ") {
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: "    ", text: clamped, style: .normal))
            } else {
                let label = String(format: "%4d", newLineNum)
                oldLineNum += 1
                newLineNum += 1
                result.append(DiffDisplayLine(id: idx + 1, lineNumberLabel: label, text: clamped, style: .normal))
            }
        }
        return (result, total, total > maxPreviewLines)
    }

    private static func parseHunkStarts(_ hunkHeader: String) -> (oldStart: Int, newStart: Int)? {
        // Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@
        let parts = hunkHeader.split(separator: " ")
        guard parts.count >= 3 else { return nil }
        let oldToken = parts[1].dropFirst() // drop '-'
        let newToken = parts[2].dropFirst() // drop '+'
        let oldStart = Int(oldToken.split(separator: ",").first ?? "") ?? 1
        let newStart = Int(newToken.split(separator: ",").first ?? "") ?? 1
        return (oldStart, newStart)
    }

    private static func clampLineText(_ raw: String) -> String {
        guard raw.count > maxLineDisplayChars else { return raw }
        let omitted = raw.count - maxLineDisplayChars
        return String(raw.prefix(maxLineDisplayChars)) + " … (+\(omitted)자 생략)"
    }

    // MARK: - Hardened Git & Snapshot Internals

    private enum GitExecResult {
        case success(Data)
        case nonZeroExit(Int32, String)
        case timedOut
        case launchFailed(String)
    }

    private static func fetchUnifiedDiff(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String?,
        baseRef: String,
        headRef: String
    ) -> Result<Data, DiffViewerError> {
        let gitArgs: [String]
        let pathArgs = oldRelativePath.map { [$0, relativePath] } ?? [relativePath]
        if headRef == stagedHeadSentinel {
            gitArgs = ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U3", "--"] + pathArgs
        } else if !baseRef.isEmpty && !headRef.isEmpty {
            gitArgs = ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U3", "\(baseRef)..\(headRef)", "--"] + pathArgs
        } else if !headRef.isEmpty {
            // Root commit (no parent) or single-commit diff: -m --first-parent --root supports merges and log.showRoot=false.
            gitArgs = ["show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv", "--no-color", "--format=", "-M", "-U3", headRef, "--"] + pathArgs
        } else {
            return .failure(.snapshotFailed("비교할 Git 기준 범위(baseRef/headRef)가 비어 있습니다."))
        }

        switch runGitHardened(repoRoot: repoRoot, args: gitArgs, maxBytes: maxGitDiffBytes) {
        case let .success(data):
            return .success(data)
        case .timedOut:
            return .failure(.snapshotFailed("Git diff 실행 시간이 3초를 초과했습니다."))
        case let .nonZeroExit(code, err):
            return .failure(.snapshotFailed("Git diff 실패 (exit \(code)): \(err)"))
        case let .launchFailed(msg):
            return .failure(.snapshotFailed("Git 실행 실패: \(msg)"))
        }
    }

    private static func readImmutableBlob(
        repoRoot: String,
        ref: String,
        relativePath: String
    ) -> (data: Data?, errorMessage: String?) {
        let spec: String
        if ref == stagedHeadSentinel {
            spec = ":\(relativePath)"
        } else if !ref.isEmpty {
            spec = "\(ref):\(relativePath)"
        } else {
            return (nil, "불변 스냅샷을 조회할 Git 참조(headRef)가 없습니다.")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["cat-file", "-e", spec], maxBytes: 1024) {
        case .success:
            break
        case .nonZeroExit:
            return (nil, nil)
        case .timedOut:
            return (nil, "Git 객체 조회 시간이 3초를 초과했습니다.")
        case let .launchFailed(msg):
            return (nil, "Git 실행 실패: \(msg)")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["show", "--no-textconv", spec], maxBytes: maxGitBlobBytes) {
        case let .success(data):
            return (data, nil)
        case .timedOut:
            return (nil, "Git 파일 스냅샷 조회 시간이 3초를 초과했습니다.")
        case let .nonZeroExit(code, err):
            return (nil, "Git 파일 스냅샷 실패 (exit \(code)): \(err)")
        case let .launchFailed(msg):
            return (nil, "Git 실행 실패: \(msg)")
        }
    }

    private static func readCommitBlobOrEmptyIfAbsent(
        repoRoot: String,
        ref: String,
        relativePath: String
    ) throws -> Data {
        let spec = "\(ref):\(relativePath)"
        switch runGitHardened(repoRoot: repoRoot, args: ["cat-file", "-e", spec], maxBytes: 1024) {
        case .success:
            break
        case .nonZeroExit:
            // Genuinely absent in this commit (newly added or deleted file).
            return Data()
        case .timedOut:
            throw DiffViewerError.snapshotFailed("Git 객체 확인 시간 초과: \(spec)")
        case let .launchFailed(msg):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(msg)")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["show", "--no-textconv", spec], maxBytes: maxGitBlobBytes) {
        case let .success(data):
            return data
        case .timedOut:
            throw DiffViewerError.snapshotFailed("Git 스냅샷 읽기 시간 초과: \(spec)")
        case let .nonZeroExit(code, err):
            throw DiffViewerError.snapshotFailed("Git 스냅샷 읽기 실패 (exit \(code)): \(err)")
        case let .launchFailed(msg):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(msg)")
        }
    }

    private static func readIndexBlobOrEmptyIfAbsent(
        repoRoot: String,
        relativePath: String
    ) throws -> Data {
        let spec = ":\(relativePath)"
        switch runGitHardened(repoRoot: repoRoot, args: ["cat-file", "-e", spec], maxBytes: 1024) {
        case .success:
            break
        case .nonZeroExit:
            return Data()
        case .timedOut:
            throw DiffViewerError.snapshotFailed("Git 인덱스 확인 시간 초과: \(spec)")
        case let .launchFailed(msg):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(msg)")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["show", "--no-textconv", spec], maxBytes: maxGitBlobBytes) {
        case let .success(data):
            return data
        case .timedOut:
            throw DiffViewerError.snapshotFailed("Git 인덱스 스냅샷 시간 초과: \(spec)")
        case let .nonZeroExit(code, err):
            throw DiffViewerError.snapshotFailed("Git 인덱스 스냅샷 실패 (exit \(code)): \(err)")
        case let .launchFailed(msg):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(msg)")
        }
    }

    private static func runGitHardened(
        repoRoot: String,
        args: [String],
        maxBytes: Int,
        timeoutSeconds: TimeInterval = 3.0
    ) -> GitExecResult {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        proc.arguments = [
            "-C", repoRoot,
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            "-c", "core.quotePath=false",
            "-c", "color.ui=never",
            "-c", "diff.external=",
            "-c", "protocol.ext.allow=never",
            "--no-optional-locks",
        ] + args

        var env = ProcessInfo.processInfo.environment
        for key in dangerousGitEnvKeys {
            env.removeValue(forKey: key)
        }
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        let outBox = LockedDataBox()
        let errBox = LockedDataBox()
        let outDone = DispatchSemaphore(value: 0)
        let errDone = DispatchSemaphore(value: 0)

        do {
            try proc.run()
        } catch {
            return .launchFailed(error.localizedDescription)
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let data = readBounded(handle: outPipe.fileHandleForReading, maxBytes: maxBytes)
            outBox.set(data)
            outDone.signal()
        }
        DispatchQueue.global(qos: .utility).async {
            let data = readBounded(handle: errPipe.fileHandleForReading, maxBytes: 16_384)
            errBox.set(data)
            errDone.signal()
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while proc.isRunning && Date() < deadline {
            usleep(5_000)
        }
        if proc.isRunning {
            proc.terminate()
            let killDeadline = Date().addingTimeInterval(0.2)
            while proc.isRunning && Date() < killDeadline {
                usleep(5_000)
            }
            if proc.isRunning {
                _ = kill(proc.processIdentifier, SIGKILL)
            }
            proc.waitUntilExit()
            _ = outDone.wait(timeout: .now() + 0.5)
            _ = errDone.wait(timeout: .now() + 0.5)
            return .timedOut
        }
        proc.waitUntilExit()
        _ = outDone.wait(timeout: .now() + 2.0)
        _ = errDone.wait(timeout: .now() + 1.0)
        guard proc.terminationStatus == 0 else {
            let errStr = String(decoding: errBox.get(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return .nonZeroExit(proc.terminationStatus, errStr)
        }
        return .success(outBox.get())
    }

    private static func readBounded(handle: FileHandle, maxBytes: Int) -> Data {
        var result = Data()
        let chunkSize = 65_536
        while true {
            let chunk = handle.readData(ofLength: chunkSize)
            if chunk.isEmpty { break }
            if result.count < maxBytes {
                let remaining = maxBytes - result.count
                if chunk.count <= remaining {
                    result.append(chunk)
                } else {
                    result.append(chunk.prefix(remaining))
                }
            }
            // Continue draining pipe to EOF so child process never blocks on full pipe buffer.
        }
        return result
    }

    private static func snapshotBaseDirectoryURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-ssh-queue-diffs-\(getuid())", isDirectory: true)
    }

    private static func ensurePrivateSnapshotBaseDirectory() throws -> URL {
        let baseURL = snapshotBaseDirectoryURL()
        var st = stat()
        if lstat(baseURL.path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid() else {
                throw DiffViewerError.snapshotFailed("임시 스냅샷 기준 디렉토리 소유권/형식이 안전하지 않습니다.")
            }
            if (st.st_mode & 0o777) != 0o700 {
                guard chmod(baseURL.path, 0o700) == 0 else {
                    throw DiffViewerError.snapshotFailed("임시 스냅샷 디렉토리 권한 0700 설정 실패")
                }
            }
            return baseURL
        }
        guard mkdir(baseURL.path, 0o700) == 0 || errno == EEXIST else {
            throw DiffViewerError.snapshotFailed("임시 스냅샷 기준 디렉토리 생성 실패 (errno \(errno))")
        }
        guard lstat(baseURL.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid()
        else {
            throw DiffViewerError.snapshotFailed("생성된 임시 스냅샷 디렉토리 검증 실패")
        }
        _ = chmod(baseURL.path, 0o700)
        return baseURL
    }

    private static func createAtomicPrivateSubdirectory(inside baseDir: URL) throws -> URL {
        let template = baseDir.appendingPathComponent("diff-XXXXXXXXXXXX").path
        var cTemplate = Array(template.utf8CString)
        let createdPtr = cTemplate.withUnsafeMutableBufferPointer { buf -> UnsafeMutablePointer<CChar>? in
            guard let base = buf.baseAddress else { return nil }
            return mkdtemp(base)
        }
        guard let ptr = createdPtr else {
            throw DiffViewerError.snapshotFailed("원자적 mkdtemp 스냅샷 디렉토리 생성 실패 (errno \(errno))")
        }
        return URL(fileURLWithPath: String(cString: ptr), isDirectory: true)
    }

    private static func writeReadOnlySnapshotAtomically(data: Data, to fileURL: URL) throws {
        let fd = open(fileURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw DiffViewerError.snapshotFailed("스냅샷 파일 생성 실패 (errno \(errno)): \(fileURL.lastPathComponent)")
        }
        defer { _ = close(fd) }

        if !data.isEmpty {
            try data.withUnsafeBytes { rawBuf in
                guard let basePtr = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = write(fd, basePtr.advanced(by: written), rawBuf.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw DiffViewerError.snapshotFailed("스냅샷 파일 쓰기 실패 (errno \(errno))")
                    }
                    written += n
                }
            }
        }
        guard fchmod(fd, 0o400) == 0 else {
            throw DiffViewerError.snapshotFailed("스냅샷 읽기 전용(0400) 권한 설정 실패 (errno \(errno))")
        }
    }

    private static func removeSnapshotDirectory(_ dirURL: URL) {
        _ = chmod(dirURL.path, 0o700)
        if let items = try? FileManager.default.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil) {
            for item in items {
                _ = chmod(item.path, 0o600)
            }
        }
        try? FileManager.default.removeItem(at: dirURL)
    }

    private static func sanitizeSnapshotBasename(_ raw: String, forceTextExtension: Bool) -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        var cleaned = String(raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
        while cleaned.hasPrefix(".") || cleaned.hasPrefix("-") {
            cleaned = "_" + String(cleaned.dropFirst())
        }
        if cleaned.isEmpty {
            cleaned = "file"
        }
        if cleaned.utf8.count > 100 {
            let ext = URL(fileURLWithPath: cleaned).pathExtension
            let stemLimit = max(16, 100 - (ext.isEmpty ? 0 : ext.utf8.count + 1))
            let stem = String(cleaned.prefix(stemLimit))
            cleaned = ext.isEmpty ? stem : "\(stem).\(ext)"
        }
        if forceTextExtension && !cleaned.lowercased().hasSuffix(".txt") {
            cleaned += ".txt"
        }
        return cleaned
    }

    private static func validateExternalFileURL(_ url: URL) throws {
        guard url.isFileURL, url.path.hasPrefix("/") else {
            throw DiffViewerError.launchFailed("외부 뷰어 대상 경로는 절대 파일 URL이어야 합니다: \(url.path)")
        }
        if containsControlOrUnsafeLineBreak(url.path) {
            throw DiffViewerError.launchFailed("외부 뷰어 경로에 제어 문자가 포함되어 차단했습니다.")
        }
    }

    private static func containsControlOrUnsafeLineBreak(_ text: String) -> Bool {
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if v <= 0x1F || v == 0x7F || v == 0x2028 || v == 0x2029 {
                return true
            }
        }
        return false
    }

    private static func isExecutableRegularFile(atPath path: String) -> Bool {
        var st = stat()
        guard stat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return false }
        return access(path, X_OK) == 0
    }

    private static func isBinaryData(_ data: Data) -> Bool {
        data.prefix(binaryCheckBytes).contains(0)
    }

    private static func normalizedMatchNeedles(_ matchedSymbols: [String]) -> [String] {
        matchedSymbols.compactMap { raw -> String? in
            let s = raw.hasSuffix("()") ? String(raw.dropLast(2)) : raw
            return s.isEmpty ? nil : s
        }
    }
}

private final class LockedDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ value: Data) {
        lock.lock()
        data = value
        lock.unlock()
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}
