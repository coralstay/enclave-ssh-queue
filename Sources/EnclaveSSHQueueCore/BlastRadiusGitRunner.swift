// ---
// title: BlastRadiusGitRunner
// description: 폭발 반경 분석용 Git 서브프로세스 래퍼 및 참조·NUL 토큰 유틸리티 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Git 프로세스 실행은 공용 HardenedProcessRunner에 위임하고, 이 모듈은 저장소 루트·SHA·
//   병합 기준·추적 파일 조회와 NUL 분리 유틸리티에만 집중해 중복을 제거한다.
// [동작] HardenedProcessRunner.runGit을 호출해 2.5초 제한 시간·바이트 상한으로 Git 출력을 수집한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 Git 폭발 반경·배치 블롭 테스트로 검증한다.
// [한계] 단일 git 호출 제한 시간은 2.5초이며 비정상 종료 또는 타임아웃 시 nil을 반환한다.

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
        let outcome = HardenedProcessRunner.runGit(
            repoRoot: repoRoot,
            arguments: args,
            stdinData: stdinData,
            maxStdoutBytes: maxBytes,
            captureStderr: false,
            timeoutSeconds: gitTimeoutSeconds
        )
        guard case let .success(outputData) = outcome else { return nil }
        return outputData
    }
}
