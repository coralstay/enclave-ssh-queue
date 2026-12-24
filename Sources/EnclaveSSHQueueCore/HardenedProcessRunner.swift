// ---
// title: HardenedProcessRunner
// description: 단일 정본 하드닝 서브프로세스·Git 실행기(위험 환경 제거·단일 스레드 poll(2) 파이프 드레인·타임아웃 감시)
// authors: [coralstay, ai-antigravity]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] BlastRadiusGitRunner, DiffViewerGitRunner, CallGraphSubprocessRunner에 중복돼 있던
//   위험 Git 환경 변수 목록과 14개 하드닝 Git 인자를 통합하고, 다수 병렬 서브프로세스 실행 시
//   DispatchQueue.global() 64-스레드 고갈 교착 없이 파이프 드레인과 타임아웃 강제 종료를 보장해야 한다.
// [동작] shell=false 직접 실행, 환경 변수 정화, 호출 스레드 단일 O_NONBLOCK poll(2) 기반
//   stdin 쓰기·stdout/stderr 제한 바이트 드레인 및 SIGTERM/SIGKILL 타임아웃 가드를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests 전체 8개 스위트(대형 Diff 파이프, 20-way 동시 스냅샷, 다언어 AST/바이트코드)로 검증한다.
// [한계] 로컬 POSIX macOS Process 실행 전용이며 타임아웃 후 종료 확인 폴링 간격은 5ms 단위로 동작한다.

import Darwin
import Foundation

internal enum HardenedProcessExecutionResult {
    case success(Data)
    case nonZeroExit(Int32, String)
    case timedOut
    case launchFailed(String)
}

internal enum HardenedProcessRunner {
    private static let readChunkSizeBytes = 65_536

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

        // Keep Pipe handles alive until after waitUntilExit; close only write end of stdin when drained.
        let deadline = Date().addingTimeInterval(max(0.05, timeoutSeconds))
        let ioResult = pumpPipesUntilEOFOrDeadline(
            stdinData: stdinData,
            stdinPipe: stdinPipe,
            stdoutPipe: stdoutPipe,
            stderrPipe: stderrPipe,
            maxStdoutBytes: max(0, maxStdoutBytes),
            maxStderrBytes: max(0, maxStderrBytes),
            deadline: deadline
        )

        if ioResult.timedOut {
            terminateAndWait(process, pollIntervalMicros: pollIntervalMicros)
            return .timedOut
        }

        let remainingTimeout = max(0.0, deadline.timeIntervalSinceNow)
        if !waitForProcessCompletion(process, timeoutSeconds: remainingTimeout, pollIntervalMicros: pollIntervalMicros) {
            return .timedOut
        }

        guard process.terminationStatus == 0 else {
            let errorText = String(decoding: ioResult.stderrData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return .nonZeroExit(process.terminationStatus, errorText)
        }
        return .success(ioResult.stdoutData)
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
            terminateAndWait(process, pollIntervalMicros: pollIntervalMicros)
            return false
        }
        process.waitUntilExit()
        return true
    }

    private struct PipePumpOutcome {
        let stdoutData: Data
        let stderrData: Data
        let timedOut: Bool
    }

    private static func pumpPipesUntilEOFOrDeadline(
        stdinData: Data?,
        stdinPipe: Pipe?,
        stdoutPipe: Pipe,
        stderrPipe: Pipe?,
        maxStdoutBytes: Int,
        maxStderrBytes: Int,
        deadline: Date
    ) -> PipePumpOutcome {
        let stdoutFD = stdoutPipe.fileHandleForReading.fileDescriptor
        configureNonBlocking(fd: stdoutFD)

        let stderrFD: Int32 = stderrPipe?.fileHandleForReading.fileDescriptor ?? -1
        if stderrFD >= 0 {
            configureNonBlocking(fd: stderrFD)
        }

        var stdinFD: Int32 = -1
        var stdinBytes = Data()
        var stdinOffset = 0
        if let stdinData, let stdinPipe {
            if stdinData.isEmpty {
                try? stdinPipe.fileHandleForWriting.close()
            } else {
                stdinFD = stdinPipe.fileHandleForWriting.fileDescriptor
                configureNonBlocking(fd: stdinFD)
                if stdinFD >= 0 {
                    _ = fcntl(stdinFD, F_SETNOSIGPIPE, 1)
                }
                stdinBytes = stdinData
            }
        }

        var stdoutData = Data()
        var stderrData = Data()
        var isStdoutOpen = stdoutFD >= 0
        var isStderrOpen = stderrFD >= 0
        var isStdinOpen = stdinFD >= 0
        var scratchBuffer = [UInt8](repeating: 0, count: readChunkSizeBytes)

        while isStdoutOpen || isStderrOpen || isStdinOpen {
            let remainingMillis = Int32(max(0, min(60_000, Int(deadline.timeIntervalSinceNow * 1000.0))))
            if remainingMillis <= 0 && Date() >= deadline {
                if isStdinOpen, let stdinPipe {
                    try? stdinPipe.fileHandleForWriting.close()
                }
                return PipePumpOutcome(stdoutData: stdoutData, stderrData: stderrData, timedOut: true)
            }

            var descriptors: [pollfd] = []
            descriptors.reserveCapacity(3)
            var stdoutSlot = -1
            var stderrSlot = -1
            var stdinSlot = -1

            if isStdoutOpen {
                stdoutSlot = descriptors.count
                descriptors.append(pollfd(fd: stdoutFD, events: Int16(POLLIN), revents: 0))
            }
            if isStderrOpen {
                stderrSlot = descriptors.count
                descriptors.append(pollfd(fd: stderrFD, events: Int16(POLLIN), revents: 0))
            }
            if isStdinOpen {
                stdinSlot = descriptors.count
                descriptors.append(pollfd(fd: stdinFD, events: Int16(POLLOUT), revents: 0))
            }

            let pollTimeout = max(Int32(1), min(remainingMillis, 50))
            let pollCount = descriptors.withUnsafeMutableBufferPointer { pointer in
                poll(pointer.baseAddress, nfds_t(pointer.count), pollTimeout)
            }
            if pollCount < 0 {
                if errno == EINTR { continue }
                break
            }
            if pollCount == 0 {
                continue
            }

            if stdinSlot >= 0 {
                let revents = descriptors[stdinSlot].revents
                if (revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                    isStdinOpen = false
                    try? stdinPipe?.fileHandleForWriting.close()
                } else if (revents & Int16(POLLOUT)) != 0 {
                    let keepOpen = writeNonBlockingChunk(
                        fd: stdinFD,
                        data: stdinBytes,
                        offset: &stdinOffset
                    )
                    if !keepOpen {
                        isStdinOpen = false
                        try? stdinPipe?.fileHandleForWriting.close()
                    }
                }
            }

            if stdoutSlot >= 0 {
                let revents = descriptors[stdoutSlot].revents
                if (revents & Int16(POLLNVAL)) != 0 {
                    isStdoutOpen = false
                } else if (revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                    isStdoutOpen = drainNonBlockingPipe(
                        fd: stdoutFD,
                        buffer: &scratchBuffer,
                        into: &stdoutData,
                        maxBytes: maxStdoutBytes
                    )
                }
            }

            if stderrSlot >= 0 {
                let revents = descriptors[stderrSlot].revents
                if (revents & Int16(POLLNVAL)) != 0 {
                    isStderrOpen = false
                } else if (revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                    isStderrOpen = drainNonBlockingPipe(
                        fd: stderrFD,
                        buffer: &scratchBuffer,
                        into: &stderrData,
                        maxBytes: maxStderrBytes
                    )
                }
            }
        }

        return PipePumpOutcome(stdoutData: stdoutData, stderrData: stderrData, timedOut: false)
    }

    private static func configureNonBlocking(fd: Int32) {
        guard fd >= 0 else { return }
        let currentFlags = fcntl(fd, F_GETFL)
        if currentFlags >= 0 {
            _ = fcntl(fd, F_SETFL, currentFlags | O_NONBLOCK)
        }
    }

    private static func writeNonBlockingChunk(fd: Int32, data: Data, offset: inout Int) -> Bool {
        while offset < data.count {
            let remaining = data.count - offset
            let written: Int = data.withUnsafeBytes { rawBuffer in
                guard let base = rawBuffer.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: offset), remaining)
            }
            if written > 0 {
                offset += written
                continue
            }
            if written < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK { return true }
                return false
            }
            return false
        }
        return false
    }

    private static func drainNonBlockingPipe(
        fd: Int32,
        buffer: inout [UInt8],
        into destination: inout Data,
        maxBytes: Int
    ) -> Bool {
        while true {
            let bytesRead = buffer.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if bytesRead > 0 {
                if destination.count < maxBytes {
                    let allowedBytes = min(bytesRead, maxBytes - destination.count)
                    destination.append(contentsOf: buffer[0..<allowedBytes])
                }
                continue
            }
            if bytesRead == 0 {
                return false
            }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK { return true }
            return false
        }
    }

    private static func terminateAndWait(_ process: Process, pollIntervalMicros: useconds_t) {
        if process.isRunning {
            process.terminate()
            let killDeadline = Date().addingTimeInterval(0.2)
            while process.isRunning && Date() < killDeadline {
                usleep(pollIntervalMicros)
            }
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
            }
        }
        process.waitUntilExit()
    }
}
