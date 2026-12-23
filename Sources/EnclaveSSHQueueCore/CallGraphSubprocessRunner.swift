// ---
// title: CallGraphSubprocessRunner
// description: 외부 컴파일러·AST 해석기 서브프로세스 제한 시간·바이트 실행 유틸리티
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Python ast, Node TypeScript Compiler API, javap 등 호스트 표준 도구를 호출할 때
//   셸 인젝션·파이프 데드락·무제한 메모리 소비를 공통 가드로 차단한다.
// [동작] executableURL 직접 실행(shell=false), 비동기 stdin 쓰기와 제한 크기 stdout 드레인, 타임아웃 강제 종료를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 다언어 AST/바이트코드 테스트로 검증한다.
// [한계] 단일 도구 호출의 기본 제한 시간은 1.8초이며 최대 stdout 4MiB까지만 수집한다.

import Darwin
import Foundation

internal enum CallGraphSubprocessRunner {
    internal static let defaultMaxOutputBytes = 4 * 1024 * 1024

    internal static func run(
        executablePath: String,
        arguments: [String],
        stdinData: Data? = nil,
        extraEnvironment: [String: String] = [:],
        maxBytes: Int = defaultMaxOutputBytes,
        timeoutSeconds: TimeInterval = 1.8
    ) -> Data? {
        guard DiffViewerLauncher.isExecutableRegularFile(atPath: executablePath) else {
            return nil
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments

        if !extraEnvironment.isEmpty {
            var environment = ProcessInfo.processInfo.environment
            for (key, value) in extraEnvironment {
                environment[key] = value
            }
            process.environment = environment
        }

        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice

        var stdinPipe: Pipe?
        if stdinData != nil {
            let pipe = Pipe()
            process.standardInput = pipe
            stdinPipe = pipe
        }

        do {
            try process.run()
        } catch {
            return nil
        }

        if let stdinData, let stdinPipe {
            writeStdinAsync(stdinData, to: stdinPipe)
        }

        let outputBox = LockedValueBox(Data())
        let readDone = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            outputBox.set(DiffViewerLauncher.readBounded(handle: stdoutPipe.fileHandleForReading, maxBytes: maxBytes))
            readDone.signal()
        }

        if !DiffViewerLauncher.waitForProcessCompletion(
            process,
            timeoutSeconds: timeoutSeconds,
            pollIntervalMicros: 5_000
        ) {
            _ = readDone.wait(timeout: .now() + 0.3)
            return nil
        }
        guard process.terminationStatus == 0 else { return nil }
        guard readDone.wait(timeout: .now() + 1.0) == .success else { return nil }
        return outputBox.get()
    }

    internal static func resolveFirstExecutable(candidates: [String]) -> String? {
        for candidate in candidates {
            if DiffViewerLauncher.isExecutableRegularFile(atPath: candidate) {
                return candidate
            }
        }
        return nil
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
