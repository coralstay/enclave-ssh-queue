// ---
// title: DiffViewerLauncher
// description: P4Merge 외부 Diff 뷰어 탐색·명령 생성·비동기 실행 파사드
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-23'
// ---
// [왜] 승인 팝오버와 CLI에서 변경 파일·1-depth 참조 파일을 클릭해 검사할 때 불변 Git 스냅샷을
//   P4Merge 좌우 비교 창으로 안전하게 실행하는 단일 진입점이 필요하다.
// [동작] 공용 상수와 P4Merge 앱 번들 탐색, /usr/bin/open 비동기 실행 명령 구성, 4초 타임아웃 프로세스 실행을 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 보안·TOCTOU·경계·P4Merge 명령 테스트로 검증한다.
// [한계] 외부 GUI Diff 실행은 호스트 macOS에 P4Merge(/Applications/p4merge.app, brew install --cask p4v) 설치가 필요하다.

import Foundation

public enum DiffViewerLauncher {
    public static let stagedHeadSentinel = "__STAGED__"
    public static let maxPreviewChars = 160_000
    public static let maxPreviewLines = 3_000
    public static let maxLineDisplayChars = 1_500
    public static let maxGitDiffBytes = 4 * 1024 * 1024
    public static let maxGitBlobBytes = 8 * 1024 * 1024
    internal static let binaryCheckBytes = 8_192

    internal static let dangerousGitEnvKeys: Set<String> = [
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

    /// Resolves installed macOS P4Merge `.app` bundle path (verifies executable `Contents/MacOS/p4merge`).
    public static func resolveP4MergeApp(searchDirectories: [URL]? = nil) -> String? {
        let directories: [URL]
        if let searchDirectories {
            directories = searchDirectories
        } else {
            let homeApplications = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Applications", isDirectory: true)
            directories = [
                URL(fileURLWithPath: "/Applications", isDirectory: true),
                homeApplications,
            ]
        }
        let bundleNames = ["p4merge.app", "P4Merge.app"]
        for directory in directories {
            for bundleName in bundleNames {
                let appURL = directory.appendingPathComponent(bundleName, isDirectory: true)
                let binaryURL = appURL.appendingPathComponent("Contents/MacOS/p4merge")
                if isExecutableRegularFile(atPath: binaryURL.path) {
                    return appURL.path
                }
            }
        }
        return nil
    }

    /// Pure command builder for P4Merge external diff launches (unit-testable without launching GUI apps).
    /// Launches P4Merge non-blockingly via `/usr/bin/open -n -a <p4merge.app> --args <left> <right>`
    /// so the 4-second launcher guard never kills the viewer window.
    public static func buildExternalCommand(
        mode: FileViewerMode = .p4merge,
        beforeURL: URL?,
        afterURL: URL,
        lineNumber _: Int? = nil,
        toolResolver: (String) -> String? = DiffViewerLauncher.resolveExecutable(named:)
    ) throws -> ViewerLaunchCommand {
        try validateExternalFileURL(afterURL)
        if let beforeURL {
            try validateExternalFileURL(beforeURL)
        }

        switch mode {
        case .p4merge:
            guard let resolvedTarget = toolResolver("p4merge") else {
                throw DiffViewerError.toolNotFound("p4merge (/Applications/p4merge.app — brew install --cask p4v)")
            }
            let leftPath = (beforeURL ?? afterURL).path
            let rightPath = afterURL.path
            let summaryPrefix = beforeURL == nil ? "P4Merge" : "P4Merge Diff"
            return ViewerLaunchCommand(
                executablePath: "/usr/bin/open",
                arguments: ["-n", "-a", resolvedTarget, "--args", leftPath, rightPath],
                summary: "\(summaryPrefix) (\(afterURL.lastPathComponent))"
            )
        }
    }

    /// Launches P4Merge with immutable `0400` Git snapshots (even for 1-depth reference files).
    /// Cleans up temporary snapshots on failure and drains `stderr` off-thread to prevent pipe deadlocks.
    public static func launchExternal(
        mode: FileViewerMode = .p4merge,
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
            let snapshots = try prepareImmutableSnapshots(
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly,
                forceTextExtension: false
            )
            createdSnapshotDir = snapshots.snapshotDir

            let beforeArg: URL? = isReferenceOnly ? nil : snapshots.beforeURL
            let command = try buildExternalCommand(
                mode: mode,
                beforeURL: beforeArg,
                afterURL: snapshots.afterURL,
                lineNumber: isReferenceOnly ? matchedLine : nil,
                toolResolver: toolResolver
            )
            return executeExternalViewerCommand(command, snapshotDirectory: createdSnapshotDir)
        } catch let viewerError as DiffViewerError {
            if let snapshotDir = createdSnapshotDir { removeSnapshotDirectory(snapshotDir) }
            return .failure(viewerError)
        } catch {
            if let snapshotDir = createdSnapshotDir { removeSnapshotDirectory(snapshotDir) }
            return .failure(.launchFailed(error.localizedDescription))
        }
    }

    /// Resolves a CLI binary strictly to an existing regular executable file (rejects directories,
    /// relative PATH entries like `.`, and unsafe tool names containing `/` or `..`).
    public static func resolveExecutable(named name: String) -> String? {
        let allowed = CharacterSet(
            charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        )
        guard !name.isEmpty,
              !name.hasPrefix("."),
              name.unicodeScalars.allSatisfy({ allowed.contains($0) })
        else { return nil }

        if name == "p4merge", let bundlePath = resolveP4MergeApp() {
            return bundlePath
        }
        let candidates = executableSearchCandidates(for: name)
        var seenPaths: Set<String> = []
        for path in candidates where seenPaths.insert(path).inserted {
            if isExecutableRegularFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    private static func executeExternalViewerCommand(
        _ command: ViewerLaunchCommand,
        snapshotDirectory: URL?
    ) -> Result<String, DiffViewerError> {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: command.executablePath)
        process.arguments = command.arguments
        process.standardOutput = FileHandle.nullDevice
        let stderrPipe = Pipe()
        process.standardError = stderrPipe

        let stderrBox = LockedValueBox(Data())
        let stderrDone = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .utility).async {
            stderrBox.set(readBounded(handle: stderrPipe.fileHandleForReading, maxBytes: 65_536))
            stderrDone.signal()
        }

        do {
            try process.run()
        } catch {
            if let snapshotDir = snapshotDirectory { removeSnapshotDirectory(snapshotDir) }
            return .failure(.launchFailed(error.localizedDescription))
        }

        if !waitForProcessCompletion(process, timeoutSeconds: 4.0, pollIntervalMicros: 10_000) {
            _ = stderrDone.wait(timeout: .now() + 0.5)
            if let snapshotDir = snapshotDirectory { removeSnapshotDirectory(snapshotDir) }
            return .failure(.launchFailed("\(command.summary) 실행 시간이 4초를 초과했습니다."))
        }
        _ = stderrDone.wait(timeout: .now() + 1.0)
        if process.terminationStatus != 0 {
            let errorText = String(decoding: stderrBox.get(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if let snapshotDir = snapshotDirectory { removeSnapshotDirectory(snapshotDir) }
            return .failure(.launchFailed(errorText.isEmpty ? "exit \(process.terminationStatus)" : errorText))
        }
        return .success(command.summary)
    }

    private static func executableSearchCandidates(for name: String) -> [String] {
        let homePath = FileManager.default.homeDirectoryForCurrentUser.path
        var candidates: [String] = [
            "\(homePath)/githubs/bin/\(name)",
            "\(homePath)/.local/bin/\(name)",
            "/opt/homebrew/bin/\(name)",
            "/usr/local/bin/\(name)",
            "/usr/bin/\(name)",
        ]
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for directory in pathEnv.split(separator: ":").map(String.init) where directory.hasPrefix("/") {
                let cleanDirectory = directory.hasSuffix("/") ? String(directory.dropLast()) : directory
                candidates.append("\(cleanDirectory)/\(name)")
            }
        }
        return candidates
    }
}
