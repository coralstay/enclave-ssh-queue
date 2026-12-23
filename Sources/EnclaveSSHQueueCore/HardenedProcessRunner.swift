// ---
// title: HardenedProcessRunner
// description: 단일 정본 하드닝 서브프로세스·Git 실행기(위험 환경 제거·F_SETNOSIGPIPE·제한 파이프 드레인·타임아웃 감시)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] BlastRadiusGitRunner, DiffViewerGitRunner, CallGraphSubprocessRunner에 중복돼 있던
//   위험 Git 환경 변수 목록, 14개 하드닝 Git 인자, 비동기 stdin 쓰기, 제한 바이트 stdout/stderr 드레인,
//   타임아웃 SIGTERM/SIGKILL 가드를 단일 보안 방화벽(Barricade)으로 통합한다.
// [동작] shell=false 직접 실행, 환경 변수 정화, 비동기 파이프 드레인 및 타임아웃 강제 종료를 공용 API로 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests 전체 8개 스위트(대형 Diff 파이프, 옵션 주입, 다언어 AST/바이트코드)로 검증한다.
// [한계] 로컬 POSIX macOS Process 실행 전용이며 타임아웃 폴링 주기는 5~10ms 단위로 동작한다.

import Darwin
import Foundation

internal enum HardenedProcessExecutionResult {
    case success(Data)
    case nonZeroExit(Int32, String)
    case timedOut
    case launchFailed(String)
}

internal enum HardenedProcessRunner {
    internal static let dangerousGitEnvironmentKeys: Set<String> = [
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

    internal static func hardenedGitArguments(repoRoot: String, subcommandArgs: [String]) -> [String] {
        [
            "-C", repoRoot,
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            "-c", "core.quotePath=false",
            "-c", "color.ui=never",
            "-c", "diff.external=",
            "-c", "protocol.ext.allow=never",
            "--no-optional-locks",
        ] + subcommandArgs
    }

    internal static func runGit(
        repoRoot: String,
        arguments: [String],
        stdinData: Data? = nil,
        maxStdoutBytes: Int,
        captureStderr: Bool = true,
        timeoutSeconds: TimeInterval = 3.0
    ) -> HardenedProcessExecutionResult {
        var sanitizedEnvironment = ProcessInfo.processInfo.environment
        for dangerousKey in dangerousGitEnvironmentKeys {
            sanitizedEnvironment.removeValue(forKey: dangerousKey)
        }
        return runProcess(
            executablePath: "/usr/bin/git",
            arguments: hardenedGitArguments(repoRoot: repoRoot, subcommandArgs: arguments),
            environment: sanitizedEnvironment,
            stdinData: stdinData,
            maxStdoutBytes: maxStdoutBytes,
            maxStderrBytes: captureStderr ? 16_384 : 0,
            timeoutSeconds: timeoutSeconds
        )
    }

    internal static func runProcess(
        executablePath: String,
        arguments: [String],
        environment: [String: String]? = nil,
        stdinData: Data? = nil,
        maxStdoutBytes: Int,
        maxStderrBytes: Int = 0,
        timeoutSeconds: TimeInterval = 2.5,
        pollIntervalMicros: useconds_t = 5_000
    ) -> HardenedProcessExecutionResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        if let environment {
            process.environment = environment
        }

        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe

        let stderrPipe: Pipe? = maxStderrBytes > 0 ? Pipe() : nil
        process.standardError = stderrPipe ?? FileHandle.nullDevice

        let stdinPipe: Pipe? = stdinData != nil ? Pipe() : nil
        if let stdinPipe {
            process.standardInput = stdinPipe
        }

        do {
            try process.run()
        } catch {
            return .launchFailed(error.localizedDescription)
        }

        if let stdinData, let stdinPipe {
            writeStdinAsync(stdinData, to: stdinPipe)
        }

        let stdoutBox = LockedValueBox(Data())
        let stdoutDone = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            stdoutBox.set(readBounded(handle: stdoutPipe.fileHandleForReading, maxBytes: maxStdoutBytes))
            stdoutDone.signal()
        }

        let stderrBox = LockedValueBox(Data())
        let stderrDone = DispatchSemaphore(value: 0)
        if let stderrPipe {
            DispatchQueue.global(qos: .utility).async {
                stderrBox.set(readBounded(handle: stderrPipe.fileHandleForReading, maxBytes: maxStderrBytes))
                stderrDone.signal()
            }
        } else {
            stderrDone.signal()
        }

        if !waitForProcessCompletion(process, timeoutSeconds: timeoutSeconds, pollIntervalMicros: pollIntervalMicros) {
            _ = stdoutDone.wait(timeout: .now() + 0.5)
            _ = stderrDone.wait(timeout: .now() + 0.5)
            return .timedOut
        }
        guard stdoutDone.wait(timeout: .now() + 2.0) == .success else {
            return .timedOut
        }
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
            guard let chunk = try? handle.read(upToCount: chunkSize), !chunk.isEmpty else {
                break
            }
            if collectedData.count < maxBytes {
                let remainingBytes = maxBytes - collectedData.count
                collectedData.append(chunk.count <= remainingBytes ? chunk : chunk.prefix(remainingBytes))
            }
        }
        return collectedData
    }

    private static func writeStdinAsync(_ stdinData: Data, to stdinPipe: Pipe) {
        DispatchQueue.global(qos: .userInitiated).async {
            let fileDescriptor = stdinPipe.fileHandleForWriting.fileDescriptor
            if fileDescriptor >= 0 {
                _ = fcntl(fileDescriptor, F_SETNOSIGPIPE, 1)
            }
            try? stdinPipe.fileHandleForWriting.write(contentsOf: stdinData)
            try? stdinPipe.fileHandleForWriting.close()
        }
    }
}
