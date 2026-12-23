// ---
// title: CallGraphSubprocessRunner
// description: 외부 컴파일러·AST 해석기 서브프로세스 실행 및 실행 파일 탐색 어댑터
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Python ast, TypeScript Compiler API, javap 등 호스트 표준 도구 실행 시
//   HardenedProcessRunner를 재사용해 파이프 드레인·타임아웃 중복을 제거한다.
// [동작] 실행 파일 정규성 확인 후 환경 변수를 병합해 HardenedProcessRunner.runProcess를 호출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 다언어 AST/바이트코드 테스트로 검증한다.
// [한계] 단일 도구 호출의 기본 제한 시간은 1.8초이며 최대 stdout 4MiB까지만 수집한다.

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

        var mergedEnvironment: [String: String]?
        if !extraEnvironment.isEmpty {
            var environment = ProcessInfo.processInfo.environment
            for (key, value) in extraEnvironment {
                environment[key] = value
            }
            mergedEnvironment = environment
        }

        let outcome = HardenedProcessRunner.runProcess(
            executablePath: executablePath,
            arguments: arguments,
            environment: mergedEnvironment,
            stdinData: stdinData,
            maxStdoutBytes: maxBytes,
            maxStderrBytes: 0,
            timeoutSeconds: timeoutSeconds
        )
        guard case let .success(outputData) = outcome else { return nil }
        return outputData
    }

    internal static func resolveFirstExecutable(candidates: [String]) -> String? {
        for candidate in candidates where DiffViewerLauncher.isExecutableRegularFile(atPath: candidate) {
            return candidate
        }
        return nil
    }
}
