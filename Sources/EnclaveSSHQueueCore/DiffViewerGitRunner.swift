// ---
// title: DiffViewerGitRunner
// description: Diff 뷰어용 하드닝 Git 실행·블롭 조회·프로세스 타임아웃·제한 파이프 드레인 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] DiffViewerLauncher의 하드닝된 /usr/bin/git 실행, Unified Diff 추출, 불변 블롭 읽기,
//   프로세스 타임아웃 가드와 제한 크기 파이프 읽기를 스냅샷 파일 관리에서 분리한다.
// [동작] 위험 Git 환경 변수를 제거한 뒤 LockedValueBox로 stdout/stderr를 비동기 드레인하며 Git 결과를 반환한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 Diff 및 스냅샷 테스트로 검증한다.
// [한계] 단일 git 호출 타임아웃은 기본 3초이며 최대 Diff 4MB·블롭 8MB까지 읽는다.

import Darwin
import Foundation

extension DiffViewerLauncher {
    internal enum GitExecResult {
        case success(Data)
        case nonZeroExit(Int32, String)
        case timedOut
        case launchFailed(String)
    }

    internal static func fetchUnifiedDiff(
        repoRoot: String,
        relativePath: String,
        oldRelativePath: String?,
        baseRef: String,
        headRef: String
    ) -> Result<Data, DiffViewerError> {
        let gitArguments: [String]
        let pathArguments = oldRelativePath.map { [$0, relativePath] } ?? [relativePath]
        if headRef == stagedHeadSentinel {
            gitArguments = [
                "diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U3", "--",
            ] + pathArguments
        } else if !baseRef.isEmpty && !headRef.isEmpty {
            gitArguments = [
                "diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U3", "\(baseRef)..\(headRef)", "--",
            ] + pathArguments
        } else if !headRef.isEmpty {
            gitArguments = [
                "show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv",
                "--no-color", "--format=", "-M", "-U3", headRef, "--",
            ] + pathArguments
        } else {
            return .failure(.snapshotFailed("비교할 Git 기준 범위(baseRef/headRef)가 비어 있습니다."))
        }

        switch runGitHardened(repoRoot: repoRoot, args: gitArguments, maxBytes: maxGitDiffBytes) {
        case let .success(data):
            return .success(data)
        case .timedOut:
            return .failure(.snapshotFailed("Git diff 실행 시간이 3초를 초과했습니다."))
        case let .nonZeroExit(code, errorText):
            return .failure(.snapshotFailed("Git diff 실패 (exit \(code)): \(errorText)"))
        case let .launchFailed(message):
            return .failure(.snapshotFailed("Git 실행 실패: \(message)"))
        }
    }

    internal static func readImmutableBlob(
        repoRoot: String,
        ref: String,
        relativePath: String
    ) -> (data: Data?, errorMessage: String?) {
        let objectSpec: String
        if ref == stagedHeadSentinel {
            objectSpec = ":\(relativePath)"
        } else if !ref.isEmpty {
            objectSpec = "\(ref):\(relativePath)"
        } else {
            return (nil, "불변 스냅샷을 조회할 Git 참조(headRef)가 없습니다.")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["cat-file", "-e", objectSpec], maxBytes: 1024) {
        case .success:
            break
        case .nonZeroExit:
            return (nil, nil)
        case .timedOut:
            return (nil, "Git 객체 조회 시간이 3초를 초과했습니다.")
        case let .launchFailed(message):
            return (nil, "Git 실행 실패: \(message)")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["show", "--no-textconv", objectSpec], maxBytes: maxGitBlobBytes) {
        case let .success(data):
            return (data, nil)
        case .timedOut:
            return (nil, "Git 파일 스냅샷 조회 시간이 3초를 초과했습니다.")
        case let .nonZeroExit(code, errorText):
            return (nil, "Git 파일 스냅샷 실패 (exit \(code)): \(errorText)")
        case let .launchFailed(message):
            return (nil, "Git 실행 실패: \(message)")
        }
    }

    internal static func readBlobOrEmptyIfAbsent(
        repoRoot: String,
        objectSpec: String,
        label: String
    ) throws -> Data {
        switch runGitHardened(repoRoot: repoRoot, args: ["cat-file", "-e", objectSpec], maxBytes: 1024) {
        case .success:
            break
        case .nonZeroExit:
            return Data()
        case .timedOut:
            throw DiffViewerError.snapshotFailed("\(label) 객체 확인 시간 초과: \(objectSpec)")
        case let .launchFailed(message):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(message)")
        }

        switch runGitHardened(repoRoot: repoRoot, args: ["show", "--no-textconv", objectSpec], maxBytes: maxGitBlobBytes) {
        case let .success(data):
            return data
        case .timedOut:
            throw DiffViewerError.snapshotFailed("\(label) 읽기 시간 초과: \(objectSpec)")
        case let .nonZeroExit(code, errorText):
            throw DiffViewerError.snapshotFailed("\(label) 읽기 실패 (exit \(code)): \(errorText)")
        case let .launchFailed(message):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(message)")
        }
    }

    internal static func runGitHardened(
        repoRoot: String,
        args: [String],
        maxBytes: Int,
        timeoutSeconds: TimeInterval = 3.0
    ) -> GitExecResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = [
            "-C", repoRoot,
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            "-c", "core.quotePath=false",
            "-c", "color.ui=never",
            "-c", "diff.external=",
            "-c", "protocol.ext.allow=never",
            "--no-optional-locks",
        ] + args

        var environment = ProcessInfo.processInfo.environment
        for dangerousKey in dangerousGitEnvKeys {
            environment.removeValue(forKey: dangerousKey)
        }
        process.environment = environment

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let stdoutBox = LockedValueBox(Data())
        let stderrBox = LockedValueBox(Data())
        let stdoutDone = DispatchSemaphore(value: 0)
        let stderrDone = DispatchSemaphore(value: 0)

        do {
            try process.run()
        } catch {
            return .launchFailed(error.localizedDescription)
        }

        DispatchQueue.global(qos: .userInitiated).async {
            stdoutBox.set(readBounded(handle: stdoutPipe.fileHandleForReading, maxBytes: maxBytes))
            stdoutDone.signal()
        }
        DispatchQueue.global(qos: .utility).async {
            stderrBox.set(readBounded(handle: stderrPipe.fileHandleForReading, maxBytes: 16_384))
            stderrDone.signal()
        }

        if !waitForProcessCompletion(process, timeoutSeconds: timeoutSeconds, pollIntervalMicros: 5_000) {
            _ = stdoutDone.wait(timeout: .now() + 0.5)
            _ = stderrDone.wait(timeout: .now() + 0.5)
            return .timedOut
        }
        _ = stdoutDone.wait(timeout: .now() + 2.0)
        _ = stderrDone.wait(timeout: .now() + 1.0)
        guard process.terminationStatus == 0 else {
            let errorText = String(decoding: stderrBox.get(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return .nonZeroExit(process.terminationStatus, errorText)
        }
        return .success(stdoutBox.get())
    }

    internal static func waitForProcessCompletion(
        _ process: Process,
        timeoutSeconds: TimeInterval,
        pollIntervalMicros: useconds_t
    ) -> Bool {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while process.isRunning && Date() < deadline {
            usleep(pollIntervalMicros)
        }
        if process.isRunning {
            process.terminate()
            let killDeadline = Date().addingTimeInterval(0.2)
            while process.isRunning && Date() < killDeadline {
                usleep(pollIntervalMicros)
            }
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
            }
            process.waitUntilExit()
            return false
        }
        process.waitUntilExit()
        return true
    }

    internal static func readBounded(handle: FileHandle, maxBytes: Int) -> Data {
        var collectedData = Data()
        let chunkSize = 65_536
        while true {
            let chunk = handle.readData(ofLength: chunkSize)
            if chunk.isEmpty { break }
            if collectedData.count < maxBytes {
                let remainingBytes = maxBytes - collectedData.count
                collectedData.append(chunk.count <= remainingBytes ? chunk : chunk.prefix(remainingBytes))
            }
        }
        return collectedData
    }
}
