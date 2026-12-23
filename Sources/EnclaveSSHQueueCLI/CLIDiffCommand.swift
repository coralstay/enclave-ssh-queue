// ---
// title: CLIDiffCommand
// description: CLI 불변 Git Diff 실행(diff) 서브커맨드 핸들러
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] diff 서브커맨드의 범위 해석, --stdout 표준출력, P4Merge 실행 경로를
//   blast 서브커맨드에서 분리해 각 파일 길이를 400줄 이하로 유지한다.
// [동작] BlastRadiusAnalyzer.resolveScope와 DiffViewerLauncher로 불변 스냅샷 Diff 또는 P4Merge 실행을 처리한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift의 diff 종단간 테스트로 검증한다.
// [한계] --stdout 미지정 시 외부 Diff 뷰어 실행은 호스트 macOS에 P4Merge 설치가 필요하다.

import EnclaveSSHQueueCore
import Foundation

private struct ResolvedDiffContext {
    let repoRoot: String
    let baseRef: String
    let headRef: String
    let oldRelativePath: String?
    let matchedSymbols: [String]
    let isKnownChanged: Bool
}

internal func handleDiff(args: CLIArgs) throws -> Int32 {
    guard let relativePath = args.positional.first, !relativePath.isEmpty else {
        fputs("오류: diff 대상 파일 상대 경로를 지정하세요. 예: enclave-ssh-queue diff Sources/Foo.swift\n", stderr)
        return 2
    }
    if args.positional.count > 1 {
        fputs("오류: diff 대상 파일은 하나만 지정할 수 있습니다.\n", stderr)
        return 2
    }
    let scope: BlastScope
    switch parseBlastScope(flags: args.flags) {
    case let .success(parsed):
        scope = parsed
    case let .failure(error):
        fputs("오류: \(error.message)\n", stderr)
        return 2
    }

    let viewerRawValue = args.options["--viewer"] ?? FileViewerMode.p4merge.rawValue
    guard let viewerMode = FileViewerMode(rawValue: viewerRawValue) else {
        fputs("오류: 지원하지 않는 --viewer 값입니다: \(viewerRawValue) (p4merge)\n", stderr)
        return 2
    }

    let repoPath = args.options["--repo"] ?? FileManager.default.currentDirectoryPath
    let isReferenceOnly = args.flags.contains("--ref")
    guard let context = resolveDiffContext(
        repoPath: repoPath,
        relativePath: relativePath,
        scope: scope,
        isReferenceOnly: isReferenceOnly
    ) else {
        fputs("오류: 유효한 Git 저장소가 아닙니다: \(repoPath)\n", stderr)
        return 1
    }

    if args.flags.contains("--stdout") {
        return printStdoutDiffPreview(
            context: context,
            relativePath: relativePath,
            isReferenceOnly: isReferenceOnly
        )
    }

    let launchResult = DiffViewerLauncher.launchExternal(
        mode: viewerMode,
        repoRoot: context.repoRoot,
        relativePath: relativePath,
        oldRelativePath: context.oldRelativePath,
        baseRef: context.baseRef,
        headRef: context.headRef,
        isReferenceOnly: isReferenceOnly
    )
    switch launchResult {
    case let .success(summary):
        print("뷰어 열기 완료: \(sanitizeTerminalText(summary))")
        return 0
    case let .failure(error):
        fputs("오류: \(error.localizedDescription)\n", stderr)
        return 1
    }
}

private func resolveDiffContext(
    repoPath: String,
    relativePath: String,
    scope: BlastScope,
    isReferenceOnly: Bool
) -> ResolvedDiffContext? {
    if isReferenceOnly {
        let report = BlastRadiusAnalyzer.analyze(workingDirectory: repoPath, scope: scope)
        guard !report.repoRoot.isEmpty else { return nil }
        var matchedSymbolSet: Set<String> = []
        for impact in report.impacts {
            for reference in impact.references where reference.file == relativePath {
                matchedSymbolSet.formUnion(reference.matchedSymbols)
            }
        }
        return ResolvedDiffContext(
            repoRoot: report.repoRoot,
            baseRef: report.baseRef,
            headRef: report.headRef,
            oldRelativePath: nil,
            matchedSymbols: Array(matchedSymbolSet).sorted(),
            isKnownChanged: true
        )
    }

    guard let resolved = BlastRadiusAnalyzer.resolveScope(workingDirectory: repoPath, scope: scope) else {
        return nil
    }
    return ResolvedDiffContext(
        repoRoot: resolved.repoRoot,
        baseRef: resolved.baseRef,
        headRef: resolved.headRef,
        oldRelativePath: resolved.renameOldPaths[relativePath],
        matchedSymbols: [],
        isKnownChanged: resolved.changeKinds[relativePath] != nil
    )
}

private func printStdoutDiffPreview(
    context: ResolvedDiffContext,
    relativePath: String,
    isReferenceOnly: Bool
) -> Int32 {
    let preview = DiffViewerLauncher.buildPreview(
        repoRoot: context.repoRoot,
        relativePath: relativePath,
        oldRelativePath: context.oldRelativePath,
        baseRef: context.baseRef,
        headRef: context.headRef,
        isReferenceOnly: isReferenceOnly,
        matchedSymbols: context.matchedSymbols
    )
    if let errorMessage = preview.errorMessage {
        fputs("오류: \(errorMessage)\n", stderr)
        return 1
    }
    if !isReferenceOnly && preview.contentKind == .emptyNoChanges && !context.isKnownChanged {
        let diskPath = URL(fileURLWithPath: context.repoRoot).appendingPathComponent(relativePath).path
        if !FileManager.default.fileExists(atPath: diskPath) {
            fputs("오류: 대상 파일을 찾을 수 없습니다: \(relativePath)\n", stderr)
            return 1
        }
    }
    print(preview.diffText)
    return 0
}
