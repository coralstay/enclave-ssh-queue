// ---
// title: BlastRadiusGitScope
// description: Git 변경 범위(staged/unpushed/branch/head) 수집 및 name-status -z 파서 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] staged·unpushed·브랜치·최신 커밋 변경 범위 선택과 -z name-status 파싱을 전담 확장으로 분리해
//   파일 크기와 중첩 깊이를 5 이하로 유지한다.
// [동작] 하드닝된 git diff/show 명령으로 수정·삭제·이름변경 파일 목록과 Unified Diff 텍스트를 수집한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 스테이지·미푸시·브랜치·머지·루트 커밋 테스트로 검증한다.
// [한계] 블롭 일괄 적재와 커밋 슬라이스 로그 파싱은 BlastRadiusBlobLoader가 담당한다.

import Foundation

extension BlastRadiusAnalyzer {
    internal struct CollectedDiffScope {
        let scopeLabel: String
        let baseRef: String
        let headRef: String
        let files: [String]
        let changeKinds: [String: FileChangeKind]
        let renameOldPaths: [String: String]
        let diffText: String
    }

    private struct NameStatusParsed {
        var files: [String] = []
        var changeKinds: [String: FileChangeKind] = [:]
        var renameOldPaths: [String: String] = [:]
    }

    internal static func collectModifiedFilesAndDiff(
        repoRoot: String,
        commandSummary: String,
        isCommitSigning: Bool,
        scope: BlastScope = .auto,
        includeDiffText: Bool = true
    ) -> CollectedDiffScope {
        let headSHA = resolveCommitSHA(repoRoot: repoRoot, ref: "HEAD")
        switch scope {
        case .staged:
            return collectStagedScope(repoRoot: repoRoot, headSHA: headSHA, includeDiffText: includeDiffText)
        case .head:
            return collectHeadScope(repoRoot: repoRoot, headSHA: headSHA, includeDiffText: includeDiffText)
        case .unpushed:
            return collectUnpushedScope(
                repoRoot: repoRoot,
                headSHA: headSHA,
                includeDiffText: includeDiffText,
                allowFallbackToHead: false
            )
        case .auto:
            let wantsStaged = isCommitSigning || commandSummary.lowercased().contains("commit")
            if wantsStaged {
                let staged = collectStagedScope(repoRoot: repoRoot, headSHA: headSHA, includeDiffText: includeDiffText)
                return staged.files.isEmpty
                    ? collectHeadScope(repoRoot: repoRoot, headSHA: headSHA, includeDiffText: includeDiffText)
                    : staged
            }
            let unpushed = collectUnpushedScope(
                repoRoot: repoRoot,
                headSHA: headSHA,
                includeDiffText: includeDiffText,
                allowFallbackToHead: false
            )
            return unpushed.files.isEmpty
                ? collectHeadScope(repoRoot: repoRoot, headSHA: headSHA, includeDiffText: includeDiffText)
                : unpushed
        }
    }

    private static func parseNameStatusZ(_ data: Data) -> NameStatusParsed {
        let tokens = splitNUL(data)
        var parsed = NameStatusParsed()
        var index = 0

        while index < tokens.count {
            let statusToken = tokens[index]
            index += 1
            guard let statusCode = statusToken.first else { continue }
            if statusCode == "R" || statusCode == "C" {
                guard index + 1 < tokens.count else { break }
                appendRenameOrCopyStatus(
                    statusCode: statusCode,
                    oldPath: tokens[index],
                    newPath: tokens[index + 1],
                    into: &parsed
                )
                index += 2
                continue
            }
            guard index < tokens.count else { break }
            let path = tokens[index]
            index += 1
            if !path.isEmpty {
                parsed.files.append(path)
                parsed.changeKinds[path] = fileChangeKind(forStatusCode: statusCode)
            }
        }
        return parsed
    }

    private static func appendRenameOrCopyStatus(
        statusCode: Character,
        oldPath: String,
        newPath: String,
        into parsed: inout NameStatusParsed
    ) {
        guard !newPath.isEmpty else { return }
        parsed.files.append(newPath)
        parsed.changeKinds[newPath] = (statusCode == "R") ? .renamed : .added
        if statusCode == "R" && !oldPath.isEmpty {
            parsed.renameOldPaths[newPath] = oldPath
        }
    }

    private static func fileChangeKind(forStatusCode statusCode: Character) -> FileChangeKind {
        switch statusCode {
        case "A": return .added
        case "M", "T": return .modified
        case "D": return .deleted
        default: return .unknown
        }
    }

    private static func emptyScope(label: String, baseRef: String = "", headRef: String = "") -> CollectedDiffScope {
        CollectedDiffScope(
            scopeLabel: label,
            baseRef: baseRef,
            headRef: headRef,
            files: [],
            changeKinds: [:],
            renameOldPaths: [:],
            diffText: ""
        )
    }

    private static func collectStagedScope(
        repoRoot: String,
        headSHA: String?,
        includeDiffText: Bool
    ) -> CollectedDiffScope {
        let baseRef = headSHA ?? ""
        let nameStatusArgs = ["diff", "--cached", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z"]
        guard let statusData = runGitData(repoRoot: repoRoot, args: nameStatusArgs, maxBytes: maxGitOutputBytes) else {
            return emptyScope(label: "커밋 스테이지", baseRef: baseRef, headRef: DiffViewerLauncher.stagedHeadSentinel)
        }
        let parsed = parseNameStatusZ(statusData)
        guard !parsed.files.isEmpty else {
            return emptyScope(label: "커밋 스테이지", baseRef: baseRef, headRef: DiffViewerLauncher.stagedHeadSentinel)
        }
        let diffArgs = ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U0"]
        let diffText = includeDiffText ? (runGitString(repoRoot: repoRoot, args: diffArgs) ?? "") : ""
        return CollectedDiffScope(
            scopeLabel: "커밋 스테이지",
            baseRef: baseRef,
            headRef: DiffViewerLauncher.stagedHeadSentinel,
            files: parsed.files,
            changeKinds: parsed.changeKinds,
            renameOldPaths: parsed.renameOldPaths,
            diffText: diffText
        )
    }

    private static func collectHeadScope(
        repoRoot: String,
        headSHA: String?,
        includeDiffText: Bool
    ) -> CollectedDiffScope {
        guard let head = headSHA else {
            return emptyScope(label: "최신 커밋")
        }
        let parentSHA = resolveCommitSHA(repoRoot: repoRoot, ref: "\(head)^1") ?? ""
        let nameStatusArgs = [
            "show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv",
            "--pretty=", "-M", "--name-status", "-z", head,
        ]
        guard let statusData = runGitData(repoRoot: repoRoot, args: nameStatusArgs, maxBytes: maxGitOutputBytes) else {
            return emptyScope(label: "최신 커밋", baseRef: parentSHA, headRef: head)
        }
        let parsed = parseNameStatusZ(statusData)
        guard !parsed.files.isEmpty else {
            return emptyScope(label: "최신 커밋", baseRef: parentSHA, headRef: head)
        }
        let diffArgs = [
            "show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv",
            "--no-color", "--format=", "-M", "-U0", head,
        ]
        let diffText = includeDiffText ? (runGitString(repoRoot: repoRoot, args: diffArgs) ?? "") : ""
        return CollectedDiffScope(
            scopeLabel: "최신 커밋",
            baseRef: parentSHA,
            headRef: head,
            files: parsed.files,
            changeKinds: parsed.changeKinds,
            renameOldPaths: parsed.renameOldPaths,
            diffText: diffText
        )
    }

    private static func collectUnpushedScope(
        repoRoot: String,
        headSHA: String?,
        includeDiffText: Bool,
        allowFallbackToHead: Bool
    ) -> CollectedDiffScope {
        guard let head = headSHA else {
            return emptyScope(label: "미푸시 커밋")
        }
        if let upstreamSHA = resolveCommitSHA(repoRoot: repoRoot, ref: "@{u}") {
            let baseSHA = resolveMergeBase(repoRoot: repoRoot, baseRef: upstreamSHA, headSHA: head) ?? upstreamSHA
            return collectRangeScope(
                repoRoot: repoRoot,
                scopeLabel: "미푸시 커밋",
                baseSHA: baseSHA,
                headSHA: head,
                includeDiffText: includeDiffText
            )
        }
        if let defaultBranch = resolveDefaultBaseBranch(repoRoot: repoRoot),
           let baseSHA = resolveMergeBase(repoRoot: repoRoot, baseRef: defaultBranch, headSHA: head),
           baseSHA != head
        {
            let branchScope = collectRangeScope(
                repoRoot: repoRoot,
                scopeLabel: "브랜치 변경",
                baseSHA: baseSHA,
                headSHA: head,
                includeDiffText: includeDiffText
            )
            if !branchScope.files.isEmpty {
                return branchScope
            }
        }
        if allowFallbackToHead {
            return collectHeadScope(repoRoot: repoRoot, headSHA: headSHA, includeDiffText: includeDiffText)
        }
        return emptyScope(label: "미푸시 커밋")
    }

    private static func collectRangeScope(
        repoRoot: String,
        scopeLabel: String,
        baseSHA: String,
        headSHA: String,
        includeDiffText: Bool
    ) -> CollectedDiffScope {
        guard baseSHA != headSHA else {
            return emptyScope(label: scopeLabel, baseRef: baseSHA, headRef: headSHA)
        }
        let rangeSpec = "\(baseSHA)..\(headSHA)"
        let nameStatusArgs = ["diff", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z", rangeSpec]
        guard let statusData = runGitData(repoRoot: repoRoot, args: nameStatusArgs, maxBytes: maxGitOutputBytes) else {
            return emptyScope(label: scopeLabel, baseRef: baseSHA, headRef: headSHA)
        }
        let parsed = parseNameStatusZ(statusData)
        guard !parsed.files.isEmpty else {
            return emptyScope(label: scopeLabel, baseRef: baseSHA, headRef: headSHA)
        }
        let diffArgs = ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U0", rangeSpec]
        let diffText = includeDiffText ? (runGitString(repoRoot: repoRoot, args: diffArgs) ?? "") : ""
        return CollectedDiffScope(
            scopeLabel: scopeLabel,
            baseRef: baseSHA,
            headRef: headSHA,
            files: parsed.files,
            changeKinds: parsed.changeKinds,
            renameOldPaths: parsed.renameOldPaths,
            diffText: diffText
        )
    }
}
