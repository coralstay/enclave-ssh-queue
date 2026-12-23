// ---
// title: DiffViewerPathSecurity
// description: Git 참조·저장소 경계 경로·심볼릭 링크 탈출·제어 문자·실행 파일 검증 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 외부 Diff 뷰어와 Git 명령 호출 전 옵션 주입, 상위 디렉토리 탈출, 끊어진 심볼릭 링크 우회,
//   제어 문자 주입을 단일 보안 검증 모듈에서 일관되게 차단한다.
// [동작] lstat 기반 경로 세그먼트 순회로 심볼릭 링크 대상을 검증하고 Git ref·URL·스냅샷 파일명·실행 파일을 정규화한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 경로·심볼릭 링크·옵션 주입 차단 테스트로 검증한다.
// [한계] POSIX 경로 규칙(macOS Darwin lstat/stat/access)을 전제로 한다.

import Darwin
import Foundation

extension DiffViewerLauncher {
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
        let allowed = CharacterSet(
            charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-~^@{}"
        )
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
        guard isSyntacticallySafeRelativePath(relativePath) else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }

        let segments = relativePath.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !segments.isEmpty, segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }

        let rootURL = URL(fileURLWithPath: repoRoot, isDirectory: true).resolvingSymlinksInPath().standardizedFileURL
        let rootPrefix = rootURL.path.hasSuffix("/") ? rootURL.path : (rootURL.path + "/")

        var cursorURL = rootURL
        for segment in segments {
            cursorURL = cursorURL.appendingPathComponent(segment)
            try verifyComponentWithinRoot(
                cursorURL: cursorURL,
                rootURL: rootURL,
                rootPrefix: rootPrefix,
                originalRelativePath: relativePath
            )
        }

        let candidate = rootURL.appendingPathComponent(relativePath).standardizedFileURL
        guard candidate.path.hasPrefix(rootPrefix) else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        return candidate
    }

    /// POSIX single-quote escaping (`'` -> `'\''`). Safe against all shell metacharacters (`$`, `` ` ``, `;`, spaces).
    public static func shellSingleQuote(_ raw: String) -> String {
        "'" + raw.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Escapes a string for embedding inside an AppleScript double-quoted literal.
    public static func appleScriptEscape(_ raw: String) -> String {
        var escaped = raw.replacingOccurrences(of: "\\", with: "\\\\")
        escaped = escaped.replacingOccurrences(of: "\"", with: "\\\"")
        escaped = escaped.replacingOccurrences(of: "\n", with: "\\n")
        escaped = escaped.replacingOccurrences(of: "\r", with: "\\r")
        return escaped
    }

    internal static func validateExternalFileURL(_ url: URL) throws {
        guard url.isFileURL, url.path.hasPrefix("/") else {
            throw DiffViewerError.launchFailed("외부 뷰어 대상 경로는 절대 파일 URL이어야 합니다: \(url.path)")
        }
        if containsControlOrUnsafeLineBreak(url.path) {
            throw DiffViewerError.launchFailed("외부 뷰어 경로에 제어 문자가 포함되어 차단했습니다.")
        }
    }

    internal static func containsControlOrUnsafeLineBreak(_ text: String) -> Bool {
        for scalar in text.unicodeScalars {
            let value = scalar.value
            if value <= 0x1F || value == 0x7F || value == 0x2028 || value == 0x2029 {
                return true
            }
        }
        return false
    }

    internal static func isExecutableRegularFile(atPath path: String) -> Bool {
        var fileStat = stat()
        guard stat(path, &fileStat) == 0 else { return false }
        guard (fileStat.st_mode & S_IFMT) == S_IFREG else { return false }
        return access(path, X_OK) == 0
    }

    internal static func sanitizeSnapshotBasename(_ raw: String, forceTextExtension: Bool) -> String {
        let allowed = CharacterSet(
            charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        )
        var cleaned = String(raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
        while cleaned.hasPrefix(".") || cleaned.hasPrefix("-") {
            cleaned = "_" + String(cleaned.dropFirst())
        }
        if cleaned.isEmpty {
            cleaned = "file"
        }
        if cleaned.utf8.count > 100 {
            let pathExtension = URL(fileURLWithPath: cleaned).pathExtension
            let stemLimit = max(16, 100 - (pathExtension.isEmpty ? 0 : pathExtension.utf8.count + 1))
            let stem = String(cleaned.prefix(stemLimit))
            cleaned = pathExtension.isEmpty ? stem : "\(stem).\(pathExtension)"
        }
        if forceTextExtension && !cleaned.lowercased().hasSuffix(".txt") {
            cleaned += ".txt"
        }
        return cleaned
    }

    private static func isSyntacticallySafeRelativePath(_ relativePath: String) -> Bool {
        guard !relativePath.isEmpty else { return false }
        if relativePath.first?.isWhitespace == true || relativePath.last?.isWhitespace == true {
            return false
        }
        if containsControlOrUnsafeLineBreak(relativePath) || relativePath.contains("\\") {
            return false
        }
        if relativePath.hasPrefix("/") || relativePath.hasSuffix("/") {
            return false
        }
        return true
    }

    private static func verifyComponentWithinRoot(
        cursorURL: URL,
        rootURL: URL,
        rootPrefix: String,
        originalRelativePath: String
    ) throws {
        var entryStat = stat()
        guard lstat(cursorURL.path, &entryStat) == 0 else { return }

        let resolvedPath: String
        if (entryStat.st_mode & S_IFMT) == S_IFLNK {
            guard let resolvedTarget = resolveSymlinkTarget(
                at: cursorURL,
                parentDirectory: cursorURL.deletingLastPathComponent()
            ) else {
                throw DiffViewerError.pathEscapesRepository(originalRelativePath)
            }
            resolvedPath = resolvedTarget.path
        } else {
            resolvedPath = cursorURL.resolvingSymlinksInPath().standardizedFileURL.path
        }

        guard resolvedPath == rootURL.path || resolvedPath.hasPrefix(rootPrefix) else {
            throw DiffViewerError.pathEscapesRepository(originalRelativePath)
        }
    }

    private static func resolveSymlinkTarget(at linkURL: URL, parentDirectory: URL) -> URL? {
        guard let destination = try? FileManager.default.destinationOfSymbolicLink(atPath: linkURL.path) else {
            return nil
        }
        let targetURL = destination.hasPrefix("/")
            ? URL(fileURLWithPath: destination)
            : parentDirectory.appendingPathComponent(destination)
        return resolveDeepestExisting(targetURL).standardizedFileURL
    }

    private static func resolveDeepestExisting(_ url: URL) -> URL {
        var current = url.standardizedFileURL
        var tailSegments: [String] = []
        while !FileManager.default.fileExists(atPath: current.path) {
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            tailSegments.append(current.lastPathComponent)
            current = parent
        }
        var resolved = current.resolvingSymlinksInPath().standardizedFileURL
        for segment in tailSegments.reversed() {
            resolved = resolved.appendingPathComponent(segment)
        }
        return resolved
    }
}
