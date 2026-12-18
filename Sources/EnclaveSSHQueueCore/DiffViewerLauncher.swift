// ---
// title: DiffViewerLauncher
// description: 불변 Git 스냅샷(TOCTOU 방어) 기반 읽기 전용 Diff 미리보기 및 VS Code·iTerm2+Neovim 외부 뷰어 실행 모듈
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 아웃박스 카드에서 파일을 클릭했을 때 macOS 기본 앱(NSWorkspace.open)으로 작업 트리 원본을 열면
//   변경 전·후 Diff를 바로 볼 수 없고 승인 대기 중 파일이 바뀌는 검사-사용 경합(TOCTOU)에도 노출된다.
// [동작] 경로 탈출(..) 검증 후 지정 Git 범위(baseRef..headRef 또는 스테이지)의 불변 스냅샷(권한 0400)을 추출해
//   내장 읽기 전용 Diff 데이터, VS Code(--diff), iTerm2+Neovim(nvim -d -R), 기본 앱 중 선택된 뷰어로 안전하게 연다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 경로 탈출 차단·POSIX 이스케이프·불변 Diff 스냅샷 테스트로 검증한다.
// [한계] iTerm2 자동화는 macOS Apple Events 권한이 필요하며, 미설치된 외부 뷰어(code/nvim)는 명시적 오류와 함께 내장 Diff 사용을 안내한다.

import Foundation

public enum FileViewerMode: String, CaseIterable, Codable, Sendable, Identifiable {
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
        case .systemDefault: return "기본 앱"
        }
    }

    public var shortBadge: String {
        switch self {
        case .builtinDiff: return "내장 Diff"
        case .vscode: return "VS Code"
        case .itermNvim: return "iTerm2+nvim"
        case .systemDefault: return "기본 앱"
        }
    }
}

public enum DiffViewerError: Error, LocalizedError, Equatable, Sendable {
    case invalidRepositoryRoot
    case pathEscapesRepository(String)
    case toolNotFound(String)
    case snapshotFailed(String)
    case launchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidRepositoryRoot:
            return "Git 저장소 루트 경로를 확인할 수 없습니다."
        case let .pathEscapesRepository(path):
            return "저장소 경계를 벗어나는 파일 경로를 차단했습니다: \(path)"
        case let .toolNotFound(tool):
            return "외부 뷰어 도구(\(tool))를 찾지 못했습니다. 내장 Diff를 사용하거나 경로를 확인하세요."
        case let .snapshotFailed(detail):
            return "불변 Git Diff 스냅샷 생성에 실패했습니다: \(detail)"
        case let .launchFailed(detail):
            return "외부 뷰어 실행에 실패했습니다: \(detail)"
        }
    }
}

public struct DiffPreviewPayload: Equatable, Sendable, Identifiable {
    public var id: String { "\(repoRoot)::\(relativePath)::\(isReferenceOnly ? "ref" : "mod")" }

    public let repoRoot: String
    public let relativePath: String
    public let baseRef: String
    public let headRef: String
    public let isReferenceOnly: Bool
    public let matchedSymbols: [String]
    public let addedLines: Int
    public let deletedLines: Int
    public let diffText: String
    public let matchedLineNumbers: [Int]
    public let errorMessage: String?

    public init(
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        matchedSymbols: [String] = [],
        addedLines: Int = 0,
        deletedLines: Int = 0,
        diffText: String = "",
        matchedLineNumbers: [Int] = [],
        errorMessage: String? = nil
    ) {
        self.repoRoot = repoRoot
        self.relativePath = relativePath
        self.baseRef = baseRef
        self.headRef = headRef
        self.isReferenceOnly = isReferenceOnly
        self.matchedSymbols = matchedSymbols
        self.addedLines = addedLines
        self.deletedLines = deletedLines
        self.diffText = diffText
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

public enum DiffViewerLauncher {
    public static let stagedHeadSentinel = "__STAGED__"
    private static let maxPreviewChars = 160_000
    private static let gitTimeoutSeconds: TimeInterval = 3.0

    /// Strictly validates that `relativePath` resolves inside `repoRoot` (blocks `..` and symlink escape).
    public static func validateRelativePath(_ relativePath: String, inside repoRoot: String) throws -> URL {
        let cleanRoot = repoRoot.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanRoot.isEmpty else {
            throw DiffViewerError.invalidRepositoryRoot
        }
        let cleanRel = relativePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanRel.isEmpty, !cleanRel.hasPrefix("/") else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        let rootURL = URL(fileURLWithPath: cleanRoot, isDirectory: true).standardizedFileURL.resolvingSymlinksInPath()
        let candidate = rootURL.appendingPathComponent(cleanRel).standardizedFileURL
        let rootPrefix = rootURL.path.hasSuffix("/") ? rootURL.path : rootURL.path + "/"
        guard candidate.path.hasPrefix(rootPrefix) else {
            throw DiffViewerError.pathEscapesRepository(relativePath)
        }
        if FileManager.default.fileExists(atPath: candidate.path) {
            let resolved = candidate.resolvingSymlinksInPath()
            guard resolved.path.hasPrefix(rootPrefix) else {
                throw DiffViewerError.pathEscapesRepository(relativePath)
            }
            return resolved
        }
        return candidate
    }

    /// Strict POSIX single-quote shell escaping (safe against spaces, quotes, $, backticks, semicolons, newlines).
    public static func shellSingleQuote(_ raw: String) -> String {
        let escaped = raw.replacingOccurrences(of: "'", with: "'\\''")
        return "'\(escaped)'"
    }

    /// Escapes a string for embedding inside an AppleScript double-quoted string literal.
    public static func appleScriptEscape(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "")
    }

    /// Builds read-only diff (for modified files) or symbol-highlighted preview (for 1-depth reference files).
    public static func buildPreview(
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        matchedSymbols: [String] = []
    ) -> DiffPreviewPayload {
        let fileURL: URL
        do {
            fileURL = try validateRelativePath(relativePath, inside: repoRoot)
        } catch {
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly,
                matchedSymbols: matchedSymbols,
                errorMessage: error.localizedDescription
            )
        }

        if isReferenceOnly {
            let text: String
            if !headRef.isEmpty, headRef != stagedHeadSentinel,
               let gitText = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "\(headRef):\(relativePath)"])
            {
                text = gitText
            } else if let diskText = try? String(contentsOf: fileURL, encoding: .utf8) {
                text = diskText
            } else {
                return DiffPreviewPayload(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    baseRef: baseRef,
                    headRef: headRef,
                    isReferenceOnly: true,
                    matchedSymbols: matchedSymbols,
                    errorMessage: "참조 파일 내용을 읽을 수 없습니다."
                )
            }

            let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
            let tokens = matchedSymbols.map { $0.replacingOccurrences(of: "()", with: "") }.filter { !$0.isEmpty }
            var matchedNums: [Int] = []
            for (idx, line) in lines.enumerated() {
                if tokens.contains(where: { line.contains($0) }) {
                    matchedNums.append(idx + 1)
                }
            }
            let capped = text.count > maxPreviewChars
                ? String(text.prefix(maxPreviewChars)) + "\n… (내장 미리보기 최대 160KB 도달 — 외부 뷰어에서 전체 열람 가능)"
                : text
            return DiffPreviewPayload(
                repoRoot: repoRoot,
                relativePath: relativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: true,
                matchedSymbols: matchedSymbols,
                diffText: capped,
                matchedLineNumbers: matchedNums
            )
        }

        let diffText = fetchUnifiedDiff(
            repoRoot: repoRoot,
            relativePath: relativePath,
            baseRef: baseRef,
            headRef: headRef
        )
        let (added, deleted) = countDiffLines(diffText)
        let capped = diffText.count > maxPreviewChars
            ? String(diffText.prefix(maxPreviewChars)) + "\n… (내장 미리보기 최대 160KB 도달 — VS Code 또는 iTerm2+nvim에서 전체 Diff 열람 가능)"
            : diffText

        return DiffPreviewPayload(
            repoRoot: repoRoot,
            relativePath: relativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: false,
            matchedSymbols: matchedSymbols,
            addedLines: added,
            deletedLines: deleted,
            diffText: capped.isEmpty ? "(변경 diff 텍스트가 비어 있거나 바이너리 파일입니다)" : capped
        )
    }

    /// Creates immutable 0400 read-only temporary snapshots of `baseRef:path` and `headRef:path` for external diff viewers.
    public static func prepareImmutableSnapshots(
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String
    ) throws -> (beforeURL: URL, afterURL: URL, snapshotDir: URL) {
        let validatedURL = try validateRelativePath(relativePath, inside: repoRoot)
        let basename = URL(fileURLWithPath: relativePath).lastPathComponent
        let safeBase = basename.replacingOccurrences(of: "/", with: "_")
        let snapDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("enclave-diff-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: snapDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        let beforeContent: String
        if !baseRef.isEmpty, let b = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "\(baseRef):\(relativePath)"]) {
            beforeContent = b
        } else {
            beforeContent = ""
        }

        let afterContent: String
        if headRef == stagedHeadSentinel {
            afterContent = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", ":\(relativePath)"]) ?? ""
        } else if !headRef.isEmpty, let a = runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "\(headRef):\(relativePath)"]) {
            afterContent = a
        } else {
            afterContent = (try? String(contentsOf: validatedURL, encoding: .utf8)) ?? ""
        }

        let beforeURL = snapDir.appendingPathComponent("BEFORE_\(safeBase)")
        let afterURL = snapDir.appendingPathComponent("AFTER_\(safeBase)")
        try beforeContent.write(to: beforeURL, atomically: true, encoding: .utf8)
        try afterContent.write(to: afterURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: beforeURL.path)
        try? FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: afterURL.path)
        return (beforeURL, afterURL, snapDir)
    }

    /// Pure command builder for deterministic unit testing of VS Code, iTerm2+Neovim, and system default launchers.
    public static func buildExternalCommand(
        mode: FileViewerMode,
        beforeURL: URL?,
        afterURL: URL,
        lineNumber: Int? = nil,
        toolResolver: (String) -> String? = resolveExecutable(named:)
    ) throws -> ViewerLaunchCommand {
        switch mode {
        case .builtinDiff:
            throw DiffViewerError.launchFailed("내장 Diff는 외부 프로세스 없이 팝오버 시트에서 직접 표시합니다.")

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
            let shellCmd: String
            if let beforeURL {
                shellCmd = "\(shellSingleQuote(nvimBin)) -d -R \(shellSingleQuote(beforeURL.path)) \(shellSingleQuote(afterURL.path))"
            } else if let line = lineNumber, line > 0 {
                shellCmd = "\(shellSingleQuote(nvimBin)) -R +\(line) \(shellSingleQuote(afterURL.path))"
            } else {
                shellCmd = "\(shellSingleQuote(nvimBin)) -R \(shellSingleQuote(afterURL.path))"
            }
            let escapedCmd = appleScriptEscape(shellCmd)
            let script = """
            tell application "iTerm2"
                activate
                if (count of windows) = 0 then
                    create window with default profile command "\(escapedCmd)"
                else
                    tell current window
                        create tab with default profile command "\(escapedCmd)"
                    end tell
                end if
            end tell
            """
            return ViewerLaunchCommand(
                executablePath: "/usr/bin/osascript",
                arguments: ["-e", script],
                summary: "iTerm2 + nvim (\(afterURL.lastPathComponent))"
            )

        case .systemDefault:
            return ViewerLaunchCommand(
                executablePath: "/usr/bin/open",
                arguments: [afterURL.path],
                summary: "기본 앱 (\(afterURL.lastPathComponent))"
            )
        }
    }

    /// Launches the chosen external diff/file viewer using immutable git snapshots (for modified files)
    /// or validated read-only paths (for 1-depth reference files).
    @discardableResult
    public static func launchExternal(
        mode: FileViewerMode,
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String,
        isReferenceOnly: Bool,
        matchedLine: Int? = nil
    ) -> Result<String, DiffViewerError> {
        do {
            let cmd: ViewerLaunchCommand
            if isReferenceOnly {
                let targetURL = try validateRelativePath(relativePath, inside: repoRoot)
                cmd = try buildExternalCommand(mode: mode, beforeURL: nil, afterURL: targetURL, lineNumber: matchedLine)
            } else {
                let snaps = try prepareImmutableSnapshots(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    baseRef: baseRef,
                    headRef: headRef
                )
                cmd = try buildExternalCommand(mode: mode, beforeURL: snaps.beforeURL, afterURL: snaps.afterURL, lineNumber: nil)
            }

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: cmd.executablePath)
            proc.arguments = cmd.arguments
            proc.standardOutput = FileHandle.nullDevice
            let errPipe = Pipe()
            proc.standardError = errPipe
            try proc.run()
            // For osascript/open/code, wait briefly (max 4s) to catch immediate launch errors without blocking UI
            let deadline = Date().addingTimeInterval(4.0)
            while proc.isRunning && Date() < deadline {
                usleep(10_000)
            }
            if !proc.isRunning && proc.terminationStatus != 0 {
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                let errMsg = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                return .failure(.launchFailed(errMsg.isEmpty ? "종료 코드 \(proc.terminationStatus)" : errMsg))
            }
            return .success(cmd.summary)
        } catch let viewerErr as DiffViewerError {
            return .failure(viewerErr)
        } catch {
            return .failure(.launchFailed(error.localizedDescription))
        }
    }

    /// Resolves `code` or `nvim` across user ~/githubs/bin, Homebrew, VS Code app bundle, and PATH.
    public static func resolveExecutable(named name: String) -> String? {
        let home = NSHomeDirectory()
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
        if let envPath = ProcessInfo.processInfo.environment["PATH"] {
            for dir in envPath.split(separator: ":").map(String.init) where !dir.isEmpty {
                candidates.append((dir as NSString).appendingPathComponent(name))
            }
        }
        let fm = FileManager.default
        for path in candidates {
            if fm.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    public static func countDiffLines(_ diffText: String) -> (added: Int, deleted: Int) {
        var added = 0
        var deleted = 0
        for rawLine in diffText.split(separator: "\n", omittingEmptySubsequences: false) {
            if rawLine.hasPrefix("+") && !rawLine.hasPrefix("+++") {
                added += 1
            } else if rawLine.hasPrefix("-") && !rawLine.hasPrefix("---") {
                deleted += 1
            }
        }
        return (added, deleted)
    }

    private static func fetchUnifiedDiff(
        repoRoot: String,
        relativePath: String,
        baseRef: String,
        headRef: String
    ) -> String {
        if headRef == stagedHeadSentinel {
            return runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "--cached", "-U3", "--", relativePath]) ?? ""
        }
        if !baseRef.isEmpty, !headRef.isEmpty {
            return runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "-U3", "\(baseRef)..\(headRef)", "--", relativePath]) ?? ""
        }
        if !headRef.isEmpty {
            return runGit(args: ["--no-optional-locks", "-C", repoRoot, "show", "--format=", "-U3", headRef, "--", relativePath]) ?? ""
        }
        return runGit(args: ["--no-optional-locks", "-C", repoRoot, "diff", "-U3", "HEAD", "--", relativePath]) ?? ""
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

        let box = LockedDataBox()
        let readDone = DispatchSemaphore(value: 0)
        let readerQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.diff-pipe-reader", qos: .userInitiated)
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
