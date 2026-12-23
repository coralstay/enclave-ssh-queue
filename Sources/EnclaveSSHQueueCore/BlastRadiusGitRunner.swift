// ---
// title: BlastRadiusGitRunner
// description: 폭발 반경 분석용 하드닝 Git 서브프로세스 실행 및 참조·NUL 토큰 유틸리티 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Git 프로세스 실행, 위험 환경 변수 제거, 파이프 드레인, 타임아웃 강제 종료와
//   SHA·NUL 분리 헬퍼를 전담 모듈로 분리해 중복 수동 잠금 상자를 제거한다.
// [동작] LockedValueBox와 DiffViewerLauncher.waitForProcessCompletion을 재사용해 /usr/bin/git을 제한 크기·시간으로 실행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 Git 폭발 반경·배치 블롭 테스트로 검증한다.
// [한계] 단일 git 호출 제한 시간은 2.5초이며 비정상 종료 또는 타임아웃 시 nil을 반환한다.

import Darwin
import Foundation

extension BlastRadiusAnalyzer {
    internal static func gitTopLevel(at directory: String) -> String? {
        guard let output = runGitString(repoRoot: directory, args: ["rev-parse", "--show-toplevel"]) else {
            return nil
        }
        let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    internal static func resolveCommitSHA(repoRoot: String, ref: String) -> String? {
        guard let output = runGitString(
            repoRoot: repoRoot,
            args: ["rev-parse", "--verify", "--end-of-options", "\(ref)^{commit}"]
        ) else {
            return nil
        }
        let sha = output.trimmingCharacters(in: .whitespacesAndNewlines)
        return sha.count >= 40 ? sha : nil
    }

    internal static func resolveMergeBase(repoRoot: String, baseRef: String, headSHA: String) -> String? {
        guard let output = runGitString(repoRoot: repoRoot, args: ["merge-base", baseRef, headSHA]) else {
            return nil
        }
        let sha = output.trimmingCharacters(in: .whitespacesAndNewlines)
        return sha.count >= 40 ? sha : nil
    }

    internal static func resolveDefaultBaseBranch(repoRoot: String) -> String? {
        if let symbolicRef = runGitString(repoRoot: repoRoot, args: ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]) {
            let trimmed = symbolicRef.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && resolveCommitSHA(repoRoot: repoRoot, ref: trimmed) != nil {
                return trimmed
            }
        }
        for candidate in ["origin/main", "origin/master", "main", "master"] {
            if resolveCommitSHA(repoRoot: repoRoot, ref: candidate) != nil {
                return candidate
            }
        }
        return nil
    }

    internal static func listTrackedFiles(repoRoot: String) -> [String] {
        guard let data = runGitData(repoRoot: repoRoot, args: ["ls-files", "-z"], maxBytes: maxGitOutputBytes) else {
            return []
        }
        return splitNUL(data).filter { !$0.isEmpty }
    }

    internal static func splitNUL(_ data: Data) -> [String] {
        guard !data.isEmpty else { return [] }
        var tokens: [String] = []
        var startIndex = data.startIndex
        while startIndex < data.endIndex {
            if let zeroIndex = data[startIndex...].firstIndex(of: 0) {
                if zeroIndex > startIndex {
                    tokens.append(String(decoding: data[startIndex..<zeroIndex], as: UTF8.self))
                }
                startIndex = data.index(after: zeroIndex)
            } else {
                tokens.append(String(decoding: data[startIndex..<data.endIndex], as: UTF8.self))
                break
            }
        }
        return tokens
    }

    internal static func isHexSHA(_ text: String) -> Bool {
        guard text.count == 40 || text.count == 64 else { return false }
        return text.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 0x30 && scalar.value <= 0x39)
                || (scalar.value >= 0x61 && scalar.value <= 0x66)
                || (scalar.value >= 0x41 && scalar.value <= 0x46)
        }
    }

    internal static func runGitString(
        repoRoot: String,
        args: [String],
        maxBytes: Int = maxGitOutputBytes
    ) -> String? {
        guard let data = runGitData(repoRoot: repoRoot, args: args, maxBytes: maxBytes) else {
            return nil
        }
        return String(decoding: data, as: UTF8.self)
    }

    internal static func runGitData(
        repoRoot: String,
        args: [String],
        stdinData: Data? = nil,
        maxBytes: Int
    ) -> Data? {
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
        let readerQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.git-pipe-reader", qos: .userInitiated)
        readerQueue.async {
            outputBox.set(readBoundedGitOutput(from: stdoutPipe.fileHandleForReading, maxBytes: maxBytes))
            readDone.signal()
        }

        if !DiffViewerLauncher.waitForProcessCompletion(
            process,
            timeoutSeconds: gitTimeoutSeconds,
            pollIntervalMicros: 5_000
        ) {
            _ = readDone.wait(timeout: .now() + 0.5)
            return nil
        }
        guard process.terminationStatus == 0 else { return nil }
        guard readDone.wait(timeout: .now() + 2.0) == .success else { return nil }
        return outputBox.get()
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

    private static func readBoundedGitOutput(from handle: FileHandle, maxBytes: Int) -> Data {
        var collected = Data()
        while true {
            guard let chunk = try? handle.read(upToCount: 65_536), !chunk.isEmpty else {
                break
            }
            if collected.count < maxBytes {
                let remaining = maxBytes - collected.count
                collected.append(chunk.count <= remaining ? chunk : chunk.prefix(remaining))
            }
        }
        return collected
    }
}
