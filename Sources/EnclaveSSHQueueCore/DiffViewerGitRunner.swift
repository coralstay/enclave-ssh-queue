// ---
// title: DiffViewerGitRunner
// description: Diff 뷰어용 불변 Git Diff·블롭 조회 어댑터 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 저수준 프로세스 실행과 환경 변수 정화는 HardenedProcessRunner에 통합하고,
//   이 확장은 DiffTargetDescriptor 기반 Unified Diff 및 불변 블롭 조회에만 집중한다.
// [동작] HardenedProcessRunner.runGit으로 Unified Diff, cat-file -e, git show 블롭 읽기를 수행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift의 Diff 및 스냅샷 테스트로 검증한다.
// [한계] 단일 git 호출 타임아웃은 기본 10초이며 최대 Diff 4MB·블롭 8MB까지 읽는다.

import Foundation

extension DiffViewerLauncher {
    internal static let defaultGitCommandTimeoutSeconds: TimeInterval = 10.0

    internal static func fetchUnifiedDiff(for target: DiffTargetDescriptor) -> Result<Data, DiffViewerError> {
        let pathArguments = target.oldRelativePath.map { [$0, target.relativePath] } ?? [target.relativePath]
        let gitArguments: [String]
        if target.headRef == stagedHeadSentinel {
            gitArguments = [
                "diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U3", "--",
            ] + pathArguments
        } else if !target.baseRef.isEmpty && !target.headRef.isEmpty {
            gitArguments = [
                "diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U3", "\(target.baseRef)..\(target.headRef)", "--",
            ] + pathArguments
        } else if !target.headRef.isEmpty {
            gitArguments = [
                "show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv",
                "--no-color", "--format=", "-M", "-U3", target.headRef, "--",
            ] + pathArguments
        } else {
            return .failure(.snapshotFailed("비교할 Git 기준 범위(baseRef/headRef)가 비어 있습니다."))
        }

        switch HardenedProcessRunner.runGit(
            repoRoot: target.repoRoot,
            arguments: gitArguments,
            maxStdoutBytes: maxGitDiffBytes,
            timeoutSeconds: defaultGitCommandTimeoutSeconds
        ) {
        case let .success(data):
            return .success(data)
        case .timedOut:
            return .failure(.snapshotFailed("Git diff 실행 시간이 \(Int(defaultGitCommandTimeoutSeconds))초를 초과했습니다."))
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

        switch HardenedProcessRunner.runGit(
            repoRoot: repoRoot,
            arguments: ["cat-file", "-e", objectSpec],
            maxStdoutBytes: 1024,
            timeoutSeconds: defaultGitCommandTimeoutSeconds
        ) {
        case .success:
            break
        case .nonZeroExit:
            return (nil, nil)
        case .timedOut:
            return (nil, "Git 객체 조회 시간이 \(Int(defaultGitCommandTimeoutSeconds))초를 초과했습니다.")
        case let .launchFailed(message):
            return (nil, "Git 실행 실패: \(message)")
        }

        switch HardenedProcessRunner.runGit(
            repoRoot: repoRoot,
            arguments: ["show", "--no-textconv", objectSpec],
            maxStdoutBytes: maxGitBlobBytes,
            timeoutSeconds: defaultGitCommandTimeoutSeconds
        ) {
        case let .success(data):
            return (data, nil)
        case .timedOut:
            return (nil, "Git 파일 스냅샷 조회 시간이 \(Int(defaultGitCommandTimeoutSeconds))초를 초과했습니다.")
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
        switch HardenedProcessRunner.runGit(
            repoRoot: repoRoot,
            arguments: ["cat-file", "-e", objectSpec],
            maxStdoutBytes: 1024,
            timeoutSeconds: defaultGitCommandTimeoutSeconds
        ) {
        case .success:
            break
        case .nonZeroExit:
            return Data()
        case .timedOut:
            throw DiffViewerError.snapshotFailed("\(label) 객체 확인 시간 초과: \(objectSpec)")
        case let .launchFailed(message):
            throw DiffViewerError.snapshotFailed("Git 실행 실패: \(message)")
        }

        switch HardenedProcessRunner.runGit(
            repoRoot: repoRoot,
            arguments: ["show", "--no-textconv", objectSpec],
            maxStdoutBytes: maxGitBlobBytes,
            timeoutSeconds: defaultGitCommandTimeoutSeconds
        ) {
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
}
