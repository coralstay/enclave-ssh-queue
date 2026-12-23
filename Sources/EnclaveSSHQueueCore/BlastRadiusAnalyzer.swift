// ---
// title: BlastRadiusAnalyzer
// description: 불변 Git 스냅샷 기반 1-depth 폭발 반경 분석 파사드 및 공통 정책 상수
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] 파일 수정·삭제·이름변경의 1-depth 영향 범위를 계산할 때 범위 결정, 심볼 추출,
//   참조 역추적, 슬라이스 평가를 단일 파사드에서 조합하면서 각 세부 구현은 전문 모듈로 분리한다.
// [동작] resolveScope와 analyze 진입점을 제공하고 확장 파일들이 공유하는 한도·불용어·확장자 상수를 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 다국어·한글·삭제·이름변경·머지·심볼릭링크·TOCTOU 테스트로 검증한다.
// [한계] 동적 리플렉션·런타임 문자열 조합·저장소 외부 참조는 정적 분석 대상 밖이며, 바이너리·*.bak·512KiB 초과 파일은 본문 스캔에서 제외한다.

import Foundation

public enum BlastRadiusAnalyzer {
    internal static let maxModifiedFilesToTrace = 256
    internal static let maxSymbolsPerFile = 24
    internal static let maxTrackedFilesToScan = 1_500
    internal static let maxFileBytes = 512 * 1024
    internal static let maxGitOutputBytes = 4 * 1024 * 1024
    internal static let maxBatchOutputBytes = 32 * 1024 * 1024
    internal static let gitTimeoutSeconds: TimeInterval = 2.5

    internal static let dangerousGitEnvKeys: Set<String> = [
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

    internal static let genericStemStoplist: Set<String> = [
        "main", "index", "readme", "license", "changelog", "security", "contributing",
        "init", "__init__", "mod", "lib", "app", "test", "tests", "spec", "config",
        "settings", "makefile", "dockerfile", "package", "setup", "types", "models",
        "utils", "helpers", "common", "constants", "errors", "client", "server", "cli",
    ]

    internal static let genericSymbolStoplist: Set<String> = [
        "init", "deinit", "main", "body", "run", "get", "set", "new", "default",
        "test", "setup", "teardown", "open", "close", "start", "stop", "read", "write",
        "send", "load", "save", "build", "create", "delete", "update", "list", "count",
        "size", "name", "value", "type", "data", "error", "result", "state", "status",
        "tostring", "equals", "hashcode", "render", "format", "parse", "encode", "decode",
        "handle", "process", "execute", "apply", "verify", "check", "validate", "reset",
        "clear", "copy", "clone", "print", "debug", "info", "warn", "log", "help",
        "if", "else", "for", "while", "switch", "case", "guard", "return", "catch", "try",
    ]

    internal static let codeExtensions: Set<String> = [
        "swift", "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "java", "kt", "kts",
        "go", "rs", "c", "cc", "cpp", "cxx", "h", "hpp", "rb", "sh", "zsh", "bash",
        "sql", "tf", "hcl", "proto", "graphql",
    ]

    internal static let binaryExtensions: Set<String> = [
        "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "pdf", "zip", "tar",
        "gz", "bz2", "xz", "7z", "dmg", "pkg", "mp3", "mp4", "mov", "wav", "woff",
        "woff2", "ttf", "otf", "eot", "o", "a", "so", "dylib", "dll", "exe", "class",
        "jar", "war", "pyc", "sqlite", "db", "db-wal", "db-shm", "bin", "dat",
    ]

    /// Lightweight scope resolver for CLI `diff` (skips the 1,500-file reference scan when `--ref` is not requested).
    public static func resolveScope(
        workingDirectory: String,
        commandSummary: String = "",
        isCommitSigning: Bool = false,
        scope: BlastScope = .auto
    ) -> ResolvedBlastScope? {
        guard !workingDirectory.isEmpty else { return nil }
        let expandedPath = (workingDirectory as NSString).expandingTildeInPath
        guard let repoRoot = gitTopLevel(at: expandedPath) else { return nil }
        let collected = collectModifiedFilesAndDiff(
            repoRoot: repoRoot,
            commandSummary: commandSummary,
            isCommitSigning: isCommitSigning,
            scope: scope,
            includeDiffText: false
        )
        return ResolvedBlastScope(
            repoRoot: repoRoot,
            scopeLabel: collected.scopeLabel,
            baseRef: collected.baseRef,
            headRef: collected.headRef,
            renameOldPaths: collected.renameOldPaths,
            changeKinds: collected.changeKinds
        )
    }

    /// Analyzes modified files + modified functions/symbols and reverse-traces 1~2 depth referencing files.
    public static func analyze(
        workingDirectory: String,
        commandSummary: String = "",
        isCommitSigning: Bool = false,
        scope: BlastScope = .auto,
        explicitWorkName: String? = nil,
        maxModifiedFiles: Int = BlastRadiusReport.defaultLargeModifiedFileThreshold,
        maxDepth: Int = 1,
        callGraphEngine: CallGraphEngine = CallGraphEngine()
    ) -> BlastRadiusReport {
        guard !workingDirectory.isEmpty else { return BlastRadiusReport() }
        let expandedPath = (workingDirectory as NSString).expandingTildeInPath
        guard let repoRoot = gitTopLevel(at: expandedPath) else { return BlastRadiusReport() }

        let collected = collectModifiedFilesAndDiff(
            repoRoot: repoRoot,
            commandSummary: commandSummary,
            isCommitSigning: isCommitSigning,
            scope: scope,
            includeDiffText: true
        )
        let allModifiedFiles = Array(Set(collected.files.filter { !$0.isEmpty })).sorted()
        guard !allModifiedFiles.isEmpty else {
            return BlastRadiusReport(
                repoRoot: repoRoot,
                scopeLabel: collected.scopeLabel,
                baseRef: collected.baseRef,
                headRef: collected.headRef,
                maxDepth: maxDepth
            )
        }

        let candidateBlobs = loadImmutableCandidateBlobs(repoRoot: repoRoot, headRef: collected.headRef)
        let extractedDiff = extractModifiedSymbolsAndLines(
            diffText: collected.diffText,
            repoRoot: repoRoot,
            headRef: collected.headRef,
            preloadedBlobs: candidateBlobs?.contents
        )
        let sliceCommits = collectSliceCommits(
            repoRoot: repoRoot,
            baseRef: collected.baseRef,
            headRef: collected.headRef,
            maxModifiedFiles: maxModifiedFiles
        )
        let baseReport = computeBlastRadiusReport(
            repoRoot: repoRoot,
            collected: collected,
            modifiedFiles: allModifiedFiles,
            extractedDiff: extractedDiff,
            candidateBlobs: candidateBlobs,
            maxDepth: maxDepth,
            callGraphEngine: callGraphEngine
        )
        let sliceSummary = ApprovalSlicePolicy.evaluate(
            modifiedFiles: allModifiedFiles,
            commits: sliceCommits,
            impacts: baseReport.impacts,
            explicitWorkName: explicitWorkName,
            maxModifiedFiles: maxModifiedFiles
        )
        return BlastRadiusReport(
            repoRoot: baseReport.repoRoot,
            scopeLabel: baseReport.scopeLabel,
            baseRef: collected.baseRef,
            headRef: collected.headRef,
            modifiedFiles: baseReport.modifiedFiles,
            modifiedSymbols: baseReport.modifiedSymbols,
            referencingFiles: baseReport.referencingFiles,
            impacts: baseReport.impacts,
            workSlice: sliceSummary,
            truncated: baseReport.truncated,
            maxDepth: baseReport.maxDepth,
            analysisTier: baseReport.analysisTier,
            callGraphProviders: baseReport.callGraphProviders,
            callEdges: baseReport.callEdges
        )
    }

    internal static func isUsefulSymbol(_ symbol: String) -> Bool {
        guard symbol.count >= 4 else { return false }
        return !genericSymbolStoplist.contains(symbol.lowercased())
    }

    internal static func isStrictBakPath(_ relativePath: String) -> Bool {
        relativePath.lowercased().hasSuffix(".bak")
    }

    internal static func isCandidateExcludedFromScan(_ relativePath: String) -> Bool {
        let lowerPath = relativePath.lowercased()
        if lowerPath.hasSuffix(".bak") || lowerPath.contains(".bak-") { return true }
        if lowerPath.hasPrefix(".build/") || lowerPath.hasPrefix("node_modules/") || lowerPath.hasPrefix(".venv/") {
            return true
        }
        return false
    }

    internal static func isLikelyBinary(_ relativePath: String) -> Bool {
        let fileExtension = URL(fileURLWithPath: relativePath).pathExtension.lowercased()
        return binaryExtensions.contains(fileExtension)
    }

    private static func computeBlastRadiusReport(
        repoRoot: String,
        collected: CollectedDiffScope,
        modifiedFiles: [String],
        extractedDiff: ExtractedDiffSymbols,
        candidateBlobs: CandidateBlobSet?,
        maxDepth: Int,
        callGraphEngine: CallGraphEngine
    ) -> BlastRadiusReport {
        if let blobs = candidateBlobs {
            return computeReferencesFromBlobs(
                repoRoot: repoRoot,
                scopeLabel: collected.scopeLabel,
                headRef: collected.headRef,
                modifiedFiles: modifiedFiles,
                modifiedSymbolsByFile: extractedDiff.symbolsByFile,
                modifiedLineNumbersByFile: extractedDiff.changedLineNumbersByFile,
                changeKinds: collected.changeKinds,
                renameOldPaths: collected.renameOldPaths,
                candidateFiles: blobs.orderedPaths,
                blobContentsByPath: blobs.contents,
                scanWasTruncated: blobs.truncated,
                maxDepth: maxDepth,
                callGraphEngine: callGraphEngine
            )
        }
        let trackedFiles = listTrackedFiles(repoRoot: repoRoot)
        return computeReferences(
            repoRoot: repoRoot,
            scopeLabel: collected.scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbolsByFile: extractedDiff.symbolsByFile,
            candidateFiles: trackedFiles,
            changeKinds: collected.changeKinds,
            renameOldPaths: collected.renameOldPaths,
            headRef: collected.headRef,
            modifiedLineNumbersByFile: extractedDiff.changedLineNumbersByFile,
            maxDepth: maxDepth,
            callGraphEngine: callGraphEngine
        )
    }
}
