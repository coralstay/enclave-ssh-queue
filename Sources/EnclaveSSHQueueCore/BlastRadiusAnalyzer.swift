// ---
// title: BlastRadiusAnalyzer
// description: 불변 Git 스냅샷 기반 수정 함수·심볼 추출, 이름변경/삭제/머지/한글경로 대응 및 1-depth 폭발 반경 분석기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] 파일 A의 함수를 수정·삭제하거나 이름을 바꿨을 때 파일명만 보거나 작업 트리 디스크를 그대로 읽으면
//   TOCTOU 변조·심볼릭 링크 탈출·머지 커밋 누락·한글 경로 깨짐·헝크 헤더 위조로 1-depth 참조가 빠질 수 있다.
// [동작] 하드닝된 git 환경(-c core.quotePath=false -z --no-ext-diff -m --first-parent, merge-base SHA 고정)으로
//   수정/삭제/이름변경 파일과 커밋 목록을 추출하고, ls-tree/cat-file 불변 블롭(또는 O_NOFOLLOW 정규 파일)에서 1-depth 참조를 역추적한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 다국어·한글·삭제·이름변경·머지·심볼릭링크·헝크위조·TOCTOU 테스트로 검증한다.
// [한계] 동적 리플렉션·런타임 문자열 조합·저장소 외부 참조는 정적 분석 대상 밖이며, 바이너리·*.bak·512KiB 초과 파일은 본문 스캔에서 제외한다.

import Darwin
import Foundation

public enum FileChangeKind: String, Codable, Equatable, Sendable {
    case added = "A"
    case modified = "M"
    case deleted = "D"
    case renamed = "R"
    case unknown = "?"
}

public struct BlastRadiusReference: Codable, Equatable, Sendable {
    public let file: String
    public let matchedSymbols: [String]

    public init(file: String, matchedSymbols: [String]) {
        self.file = file
        self.matchedSymbols = matchedSymbols
    }
}

public struct BlastRadiusFileImpact: Codable, Equatable, Sendable {
    public let modifiedFile: String
    public let changeKind: FileChangeKind
    public let oldPath: String?
    public let modifiedSymbols: [String]
    public let referencedBy: [String]
    public let references: [BlastRadiusReference]

    public init(
        modifiedFile: String,
        changeKind: FileChangeKind = .modified,
        oldPath: String? = nil,
        modifiedSymbols: [String] = [],
        referencedBy: [String] = [],
        references: [BlastRadiusReference] = []
    ) {
        self.modifiedFile = modifiedFile
        self.changeKind = changeKind
        self.oldPath = oldPath
        self.modifiedSymbols = modifiedSymbols
        self.referencedBy = referencedBy
        self.references = references
    }

    private enum CodingKeys: String, CodingKey {
        case modifiedFile
        case changeKind
        case oldPath
        case modifiedSymbols
        case referencedBy
        case references
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.modifiedFile = try c.decode(String.self, forKey: .modifiedFile)
        self.changeKind = try c.decodeIfPresent(FileChangeKind.self, forKey: .changeKind) ?? .modified
        self.oldPath = try c.decodeIfPresent(String.self, forKey: .oldPath)
        self.modifiedSymbols = try c.decodeIfPresent([String].self, forKey: .modifiedSymbols) ?? []
        self.referencedBy = try c.decodeIfPresent([String].self, forKey: .referencedBy) ?? []
        self.references = try c.decodeIfPresent([BlastRadiusReference].self, forKey: .references) ?? []
    }
}

public struct BlastRadiusReport: Codable, Equatable, Sendable {
    public let repoRoot: String
    public let scopeLabel: String
    public let baseRef: String
    public let headRef: String
    public let modifiedFiles: [String]
    public let modifiedSymbols: [String]
    public let referencingFiles: [String]
    public let impacts: [BlastRadiusFileImpact]
    public let workSlice: WorkSliceSummary
    public let truncated: Bool

    public init(
        repoRoot: String = "",
        scopeLabel: String = "",
        baseRef: String = "",
        headRef: String = "",
        modifiedFiles: [String] = [],
        modifiedSymbols: [String] = [],
        referencingFiles: [String] = [],
        impacts: [BlastRadiusFileImpact] = [],
        workSlice: WorkSliceSummary? = nil,
        truncated: Bool = false
    ) {
        self.repoRoot = repoRoot
        self.scopeLabel = scopeLabel
        self.baseRef = baseRef
        self.headRef = headRef
        self.modifiedFiles = modifiedFiles
        self.modifiedSymbols = modifiedSymbols
        self.referencingFiles = referencingFiles
        self.impacts = impacts
        self.workSlice = workSlice ?? ApprovalSlicePolicy.evaluate(
            modifiedFiles: modifiedFiles,
            impacts: impacts,
            maxModifiedFiles: BlastRadiusReport.defaultLargeModifiedFileThreshold
        )
        self.truncated = truncated
    }

    private enum CodingKeys: String, CodingKey {
        case repoRoot
        case scopeLabel
        case baseRef
        case headRef
        case modifiedFiles
        case modifiedSymbols
        case referencingFiles
        case impacts
        case workSlice
        case truncated
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.repoRoot = try c.decodeIfPresent(String.self, forKey: .repoRoot) ?? ""
        self.scopeLabel = try c.decodeIfPresent(String.self, forKey: .scopeLabel) ?? ""
        self.baseRef = try c.decodeIfPresent(String.self, forKey: .baseRef) ?? ""
        self.headRef = try c.decodeIfPresent(String.self, forKey: .headRef) ?? ""
        let modFiles = try c.decodeIfPresent([String].self, forKey: .modifiedFiles) ?? []
        self.modifiedFiles = modFiles
        self.modifiedSymbols = try c.decodeIfPresent([String].self, forKey: .modifiedSymbols) ?? []
        self.referencingFiles = try c.decodeIfPresent([String].self, forKey: .referencingFiles) ?? []
        let decodedImpacts = try c.decodeIfPresent([BlastRadiusFileImpact].self, forKey: .impacts) ?? []
        self.impacts = decodedImpacts
        self.workSlice = try c.decodeIfPresent(WorkSliceSummary.self, forKey: .workSlice)
            ?? ApprovalSlicePolicy.evaluate(
                modifiedFiles: modFiles,
                impacts: decodedImpacts,
                maxModifiedFiles: BlastRadiusReport.defaultLargeModifiedFileThreshold
            )
        self.truncated = try c.decodeIfPresent(Bool.self, forKey: .truncated) ?? false
    }

    public static let defaultLargeModifiedFileThreshold = ApprovalSlicePolicy.defaultMaxModifiedFiles
    public static let defaultLargeReferencingFileThreshold = 15

    public var isEmpty: Bool {
        modifiedFiles.isEmpty
    }

    public var totalAffectedCount: Int {
        Set(modifiedFiles).union(referencingFiles).count
    }

    public var workTagBadge: String? {
        workSlice.aggregatedBadgeLabel ?? workSlice.primaryWorkTag?.badgeLabel
    }

    /// 3~5 file compression budget check (counts human-edited files separately from non-executable lockfiles/raw reports).
    public func isLargeChange(
        maxModifiedFiles: Int = BlastRadiusReport.defaultLargeModifiedFileThreshold,
        maxReferencingFiles: Int = BlastRadiusReport.defaultLargeReferencingFileThreshold
    ) -> Bool {
        guard !modifiedFiles.isEmpty else { return false }
        let unpopulatedSlice = workSlice.humanModifiedFiles.isEmpty && workSlice.generatedModifiedFiles.isEmpty
        let effectiveHumanCount = unpopulatedSlice ? modifiedFiles.count : workSlice.humanModifiedFiles.count

        let limit = max(0, maxModifiedFiles)
        let refLimit = max(0, maxReferencingFiles)

        let commitExceeded = workSlice.commits.contains { $0.humanFileCount > limit }
        let mixedWorks = workSlice.hasMixedWorkNames
        let aggregateCap = max(1, limit) * ApprovalSlicePolicy.maxMultiCommitHumanAggregateMultiplier

        var seenSteps: Set<String> = []
        var hasDuplicateSteps = false
        for c in workSlice.commits {
            if let tag = c.workTag, let idx = tag.stepIndex, let tot = tag.stepTotal {
                if !seenSteps.insert("\(idx)/\(tot)").inserted {
                    hasDuplicateSteps = true
                }
            }
        }

        let allTaggedCompact = !workSlice.commits.isEmpty
            && !mixedWorks
            && !hasDuplicateSteps
            && workSlice.commits.allSatisfy { $0.workTag != nil && $0.humanFileCount <= limit }
            && effectiveHumanCount <= aggregateCap

        let filesExceeded = commitExceeded || mixedWorks || (!allTaggedCompact && effectiveHumanCount > limit)
        return filesExceeded || referencingFiles.count > refLimit
    }

    public var warningLabel: String? {
        guard isLargeChange() else { return nil }
        return "대규모 변경 주의 (수정 \(modifiedFiles.count) · 사람 \(workSlice.humanModifiedFiles.count)/\(BlastRadiusReport.defaultLargeModifiedFileThreshold) · 1-depth \(referencingFiles.count))"
    }

    /// Compact label embedded directly inside the approval button (e.g., "[업무] 1~2/2 · 수정 4 · 함수 3 · 1-depth 2").
    public var buttonBadge: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let tagPart = workTagBadge.map { "\($0) · " } ?? ""
        if !modifiedSymbols.isEmpty {
            return "\(tagPart)수정 \(modifiedFiles.count) · 함수 \(modifiedSymbols.count) · 1-depth \(referencingFiles.count)"
        }
        return "\(tagPart)수정 \(modifiedFiles.count) · 1-depth \(referencingFiles.count)"
    }

    /// Deterministic risk categories derived strictly from immutable modified file paths (zero LLM).
    public var sensitivePathCategories: [String] {
        guard !modifiedFiles.isEmpty else { return [] }
        var categories: [String] = []
        var hasSecurity = false
        var hasCI = false
        var hasInfra = false
        var hasDatabase = false
        var hasBuildDependency = false

        for rawPath in modifiedFiles {
            let normalizedPath = rawPath.lowercased()
            let fileName = URL(fileURLWithPath: normalizedPath).lastPathComponent

            if normalizedPath.hasPrefix(".github/workflows/")
                || normalizedPath.contains("/.github/workflows/")
                || normalizedPath.hasPrefix("rulesets/")
                || normalizedPath.contains("/rulesets/")
            {
                hasCI = true
            }
            if normalizedPath.contains("security")
                || normalizedPath.contains("auth")
                || normalizedPath.contains("rls")
                || normalizedPath.contains("secret")
                || fileName == ".env"
                || fileName.hasPrefix(".env.")
                || fileName.hasSuffix(".entitlements")
                || fileName.hasSuffix(".pem")
                || fileName.hasSuffix(".key")
            {
                hasSecurity = true
            }
            if normalizedPath.hasPrefix("infra/")
                || normalizedPath.contains("/infra/")
                || normalizedPath.contains("terraform")
                || fileName.hasSuffix(".tf")
                || fileName.hasSuffix(".tfvars")
                || normalizedPath.hasPrefix("helm/")
                || normalizedPath.contains("/helm/")
                || normalizedPath.hasPrefix("k8s/")
                || normalizedPath.contains("/k8s/")
                || fileName == "dockerfile"
                || fileName.hasPrefix("dockerfile.")
                || fileName.hasPrefix("docker-compose")
            {
                hasInfra = true
            }
            if fileName.hasSuffix(".sql")
                || normalizedPath.contains("migration")
                || normalizedPath.contains("alembic")
                || normalizedPath.contains("flyway")
            {
                hasDatabase = true
            }
            if fileName == "package.swift"
                || fileName == "package.json"
                || fileName == "package-lock.json"
                || fileName == "pyproject.toml"
                || fileName == "build.gradle"
                || fileName == "build.gradle.kts"
                || fileName == "pom.xml"
                || fileName == "makefile"
                || fileName == ".tool-versions"
            {
                hasBuildDependency = true
            }
        }

        if hasSecurity { categories.append("보안·인증") }
        if hasCI { categories.append("CI") }
        if hasInfra { categories.append("인프라") }
        if hasDatabase { categories.append("DB·SQL") }
        if hasBuildDependency { categories.append("빌드·의존성") }
        return categories
    }

    /// Concise deterministic scope tag embedded inside the 1-line Git approval summary.
    public var compactScopeSummary: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let truncationSuffix = truncated ? "+" : ""
        var summaryParts: [String] = ["수정 \(modifiedFiles.count)개"]
        if !referencingFiles.isEmpty {
            summaryParts.append("1-depth \(referencingFiles.count)\(truncationSuffix)개")
        }
        let sensitiveCategories = sensitivePathCategories
        if !sensitiveCategories.isEmpty {
            summaryParts.append("[민감: \(sensitiveCategories.joined(separator: "·"))]")
        }
        return summaryParts.joined(separator: " · ")
    }

    /// Concise 1-line summary for outbox cards, pending-summary.md, and CLI output.
    public var summaryLine: String {
        guard !modifiedFiles.isEmpty else { return "" }
        let suffix = truncated ? "+" : ""
        let tagPart = workTagBadge.map { "\($0) " } ?? ""
        let scope = scopeLabel.isEmpty ? "" : "[\(scopeLabel)] "
        let fnPart = modifiedSymbols.isEmpty ? "" : "(함수 \(modifiedSymbols.count)개)"
        return "\(tagPart)\(scope)수정 \(modifiedFiles.count)개\(fnPart) → 1-depth 참조 \(referencingFiles.count)\(suffix)개 (총 \(totalAffectedCount)\(suffix)개)"
    }
}

public enum BlastScope: String, Sendable {
    case auto
    case staged
    case unpushed
    case head
}

public struct ResolvedBlastScope: Equatable, Sendable {
    public let repoRoot: String
    public let scopeLabel: String
    public let baseRef: String
    public let headRef: String
    public let renameOldPaths: [String: String]
    public let changeKinds: [String: FileChangeKind]

    public init(
        repoRoot: String,
        scopeLabel: String,
        baseRef: String,
        headRef: String,
        renameOldPaths: [String: String] = [:],
        changeKinds: [String: FileChangeKind] = [:]
    ) {
        self.repoRoot = repoRoot
        self.scopeLabel = scopeLabel
        self.baseRef = baseRef
        self.headRef = headRef
        self.renameOldPaths = renameOldPaths
        self.changeKinds = changeKinds
    }
}

public enum BlastRadiusAnalyzer {
    private static let maxModifiedFilesToTrace = 256
    private static let maxSymbolsPerFile = 24
    private static let maxTrackedFilesToScan = 1_500
    private static let maxFileBytes = 512 * 1024
    private static let maxGitOutputBytes = 4 * 1024 * 1024
    private static let maxBatchOutputBytes = 32 * 1024 * 1024
    private static let gitTimeoutSeconds: TimeInterval = 2.5

    private static let dangerousGitEnvKeys: Set<String> = [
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

    private static let genericStemStoplist: Set<String> = [
        "main", "index", "readme", "license", "changelog", "security", "contributing",
        "init", "__init__", "mod", "lib", "app", "test", "tests", "spec", "config",
        "settings", "makefile", "dockerfile", "package", "setup", "types", "models",
        "utils", "helpers", "common", "constants", "errors", "client", "server", "cli",
    ]

    private static let genericSymbolStoplist: Set<String> = [
        "init", "deinit", "main", "body", "run", "get", "set", "new", "default",
        "test", "setup", "teardown", "open", "close", "start", "stop", "read", "write",
        "send", "load", "save", "build", "create", "delete", "update", "list", "count",
        "size", "name", "value", "type", "data", "error", "result", "state", "status",
        "tostring", "equals", "hashcode", "render", "format", "parse", "encode", "decode",
        "handle", "process", "execute", "apply", "verify", "check", "validate", "reset",
        "clear", "copy", "clone", "print", "debug", "info", "warn", "log", "help",
        "if", "else", "for", "while", "switch", "case", "guard", "return", "catch", "try",
    ]

    private static let codeExtensions: Set<String> = [
        "swift", "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "java", "kt", "kts",
        "go", "rs", "c", "cc", "cpp", "cxx", "h", "hpp", "rb", "sh", "zsh", "bash",
        "sql", "tf", "hcl", "proto", "graphql",
    ]

    private static let binaryExtensions: Set<String> = [
        "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "pdf", "zip", "tar",
        "gz", "bz2", "xz", "7z", "dmg", "pkg", "mp3", "mp4", "mov", "wav", "woff",
        "woff2", "ttf", "otf", "eot", "o", "a", "so", "dylib", "dll", "exe", "class",
        "jar", "war", "pyc", "sqlite", "db", "db-wal", "db-shm", "bin", "dat",
    ]

    private static let hunkHeaderRegex: NSRegularExpression = {
        try! NSRegularExpression(pattern: #"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$"#)
    }()

    // Precompiled multi-language declaration patterns (safe linear patterns, zero per-line recompilation).
    private static let declarationRegexes: [NSRegularExpression] = {
        let patterns: [String] = [
            // Swift / Go: func name(...) or func (recv) name(...)
            #"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            // Python / Ruby: def name(...) / async def name(...)
            #"\b(?:async\s+)?def\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]*)\b"#,
            // Rust: fn name(...)
            #"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            // Kotlin: fun name(...)
            #"\bfun\s+(?:<[^>]*>\s*)?(?:[A-Za-z0-9_.]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
            // JS/TS: function name(...)
            #"\bfunction\s*\*?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("#,
            // JS/TS arrow / assigned function: export const name = (...) =>
            #"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>"#,
            // Shell: name() {
            #"^([A-Za-z_][A-Za-z0-9_-]*)\s*\(\)\s*\{"#,
            // Java / C# / C / C++ method header with modifier & non-backtracking return type token
            #"^(?:(?:public|private|protected|internal|static|final|override|virtual|inline|extern|synchronized|async)\s+)+(?:[A-Za-z_][A-Za-z0-9_<>,\.\*\[\]?]*\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
            // Type declarations: class/struct/enum/actor/protocol/interface/trait
            #"\b(?:class|struct|enum|actor|protocol|interface|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"#,
        ]
        return patterns.compactMap { try? NSRegularExpression(pattern: $0) }
    }()

    /// Lightweight scope resolver for CLI `diff` (skips the 1,500-file reference scan when `--ref` is not requested).
    public static func resolveScope(
        workingDirectory: String,
        commandSummary: String = "",
        isCommitSigning: Bool = false,
        scope: BlastScope = .auto
    ) -> ResolvedBlastScope? {
        guard !workingDirectory.isEmpty else { return nil }
        let expanded = (workingDirectory as NSString).expandingTildeInPath
        guard let repoRoot = gitTopLevel(at: expanded) else { return nil }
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

    /// Analyzes modified files + modified functions/symbols and reverse-traces 1-depth referencing files.
    public static func analyze(
        workingDirectory: String,
        commandSummary: String = "",
        isCommitSigning: Bool = false,
        scope: BlastScope = .auto,
        explicitWorkName: String? = nil,
        maxModifiedFiles: Int = BlastRadiusReport.defaultLargeModifiedFileThreshold
    ) -> BlastRadiusReport {
        guard !workingDirectory.isEmpty else { return BlastRadiusReport() }
        let expanded = (workingDirectory as NSString).expandingTildeInPath
        guard let repoRoot = gitTopLevel(at: expanded) else { return BlastRadiusReport() }

        let collected = collectModifiedFilesAndDiff(
            repoRoot: repoRoot,
            commandSummary: commandSummary,
            isCommitSigning: isCommitSigning,
            scope: scope,
            includeDiffText: true
        )
        // Preserve ALL committed/staged modified files in the report (zero omission — never hide modified files!).
        // Only strict `.bak` files have their content skipped during symbol/reference scanning.
        let allModified = Array(Set(collected.files.filter { !$0.isEmpty })).sorted()
        guard !allModified.isEmpty else {
            return BlastRadiusReport(
                repoRoot: repoRoot,
                scopeLabel: collected.scopeLabel,
                baseRef: collected.baseRef,
                headRef: collected.headRef
            )
        }

        // Load immutable candidate blobs ONCE first so BOTH extractModifiedSymbols AND computeReferencesFromBlobs
        // share the same single-process `git cat-file --batch` reads (zero per-file `git show` subprocesses!).
        let candidateBlobs = loadImmutableCandidateBlobs(repoRoot: repoRoot, headRef: collected.headRef)
        let symbolsByFile = extractModifiedSymbols(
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
        let baseReport: BlastRadiusReport
        if let blobs = candidateBlobs {
            baseReport = computeReferencesFromBlobs(
                repoRoot: repoRoot,
                scopeLabel: collected.scopeLabel,
                modifiedFiles: allModified,
                modifiedSymbolsByFile: symbolsByFile,
                changeKinds: collected.changeKinds,
                renameOldPaths: collected.renameOldPaths,
                candidateFiles: blobs.orderedPaths,
                blobContentsByPath: blobs.contents,
                scanWasTruncated: blobs.truncated
            )
        } else {
            let tracked = listTrackedFiles(repoRoot: repoRoot)
            baseReport = computeReferences(
                repoRoot: repoRoot,
                scopeLabel: collected.scopeLabel,
                modifiedFiles: allModified,
                modifiedSymbolsByFile: symbolsByFile,
                candidateFiles: tracked,
                changeKinds: collected.changeKinds,
                renameOldPaths: collected.renameOldPaths
            )
        }

        let sliceSummary = ApprovalSlicePolicy.evaluate(
            modifiedFiles: allModified,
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
            truncated: baseReport.truncated
        )
    }

    /// Parses unified `git diff -U0` output safely with hunk-state tracking (immune to `++ /dev/null` or
    /// `++ b/../../etc/passwd` body spoofing) and extracts symbols for modified AND deleted files.
    public static func extractModifiedSymbols(
        diffText: String,
        repoRoot: String,
        headRef: String = "",
        preloadedBlobs: [String: String]? = nil
    ) -> [String: [String]] {
        guard !diffText.isEmpty else { return [:] }
        var symbolsByFile: [String: Set<String>] = [:]
        var changedLineNumbersByFile: [String: [Int]] = [:]

        var inHeader = true
        var oldRemaining = 0
        var newRemaining = 0
        var pendingOldFile = ""
        var currentFile = ""
        var currentIsDeleted = false

        for rawLine in diffText.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)

            if line.hasPrefix("diff --git ") {
                inHeader = true
                oldRemaining = 0
                newRemaining = 0
                pendingOldFile = ""
                currentFile = ""
                currentIsDeleted = false
                continue
            }

            if inHeader {
                if line.hasPrefix("--- a/") {
                    pendingOldFile = stripDiffHeaderPath(String(line.dropFirst("--- a/".count)))
                    continue
                }
                if line.hasPrefix("--- \"a/") {
                    pendingOldFile = unquoteGitHeaderPath(String(line.dropFirst("--- ".count)), expectedPrefix: "a/")
                    continue
                }
                if line.hasPrefix("+++ b/") {
                    let candidate = stripDiffHeaderPath(String(line.dropFirst("+++ b/".count)))
                    currentFile = isStrictBakPath(candidate) ? "" : candidate
                    currentIsDeleted = false
                    continue
                }
                if line.hasPrefix("+++ \"b/") {
                    let candidate = unquoteGitHeaderPath(String(line.dropFirst("+++ ".count)), expectedPrefix: "b/")
                    currentFile = isStrictBakPath(candidate) ? "" : candidate
                    currentIsDeleted = false
                    continue
                }
                if line.hasPrefix("+++ /dev/null") {
                    // Deleted file: keep `pendingOldFile` so deleted function symbols ARE extracted for 1-depth tracing!
                    currentFile = isStrictBakPath(pendingOldFile) ? "" : pendingOldFile
                    currentIsDeleted = true
                    continue
                }
            }

            if (inHeader || (oldRemaining == 0 && newRemaining == 0)), line.hasPrefix("@@ ") {
                if let hunk = parseHunkHeader(line) {
                    inHeader = false
                    oldRemaining = hunk.oldCount
                    newRemaining = hunk.newCount
                    guard !currentFile.isEmpty else { continue }
                    if !currentIsDeleted && hunk.newStart > 0 {
                        changedLineNumbersByFile[currentFile, default: []].append(hunk.newStart)
                    }
                    if let ctxSym = extractDeclarationSymbol(from: hunk.context) {
                        symbolsByFile[currentFile, default: []].insert(ctxSym)
                    }
                }
                continue
            }

            guard !inHeader else { continue }

            // Strictly consume only lines belonging to the active hunk so body lines like `++ /dev/null`
            // or `++ b/../../etc/passwd` NEVER alter header state!
            if line.hasPrefix("\\ ") {
                continue
            }
            if line.hasPrefix("+") {
                if newRemaining > 0 { newRemaining -= 1 }
                if !currentFile.isEmpty {
                    let codeLine = String(line.dropFirst())
                    if let declSym = extractDeclarationSymbol(from: codeLine) {
                        symbolsByFile[currentFile, default: []].insert(declSym)
                    }
                }
            } else if line.hasPrefix("-") {
                if oldRemaining > 0 { oldRemaining -= 1 }
                if !currentFile.isEmpty {
                    let codeLine = String(line.dropFirst())
                    if let declSym = extractDeclarationSymbol(from: codeLine) {
                        symbolsByFile[currentFile, default: []].insert(declSym)
                    }
                }
            } else if line.hasPrefix(" ") || line.isEmpty {
                if oldRemaining > 0 { oldRemaining -= 1 }
                if newRemaining > 0 { newRemaining -= 1 }
            }
        }

        // Scan upward from each changed hunk line to capture enclosing function declarations.
        // Prefer immutable Git blob when `headRef` is known; fall back to validated O_NOFOLLOW regular file only for pure tests.
        for (relPath, lineNumbers) in changedLineNumbersByFile {
            let ext = URL(fileURLWithPath: relPath).pathExtension.lowercased()
            guard codeExtensions.contains(ext), !isStrictBakPath(relPath) else { continue }
            guard let text = preloadedBlobs?[relPath]
                ?? readSourceTextSafely(repoRoot: repoRoot, headRef: headRef, relativePath: relPath)
            else {
                continue
            }
            let fileLines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
            let isPython = (ext == "py")

            for lineNum in lineNumbers {
                if let enclosing = findEnclosingSymbol(in: fileLines, aroundOneBasedLine: lineNum, isPython: isPython) {
                    symbolsByFile[relPath, default: []].insert(enclosing)
                }
            }
        }

        var result: [String: [String]] = [:]
        for (file, set) in symbolsByFile {
            let cleaned = set
                .filter { isUsefulSymbol($0) }
                .sorted()
                .prefix(maxSymbolsPerFile)
            if !cleaned.isEmpty {
                result[file] = Array(cleaned)
            }
        }
        return result
    }

    /// Pure 1-depth reference tracer over local files (strictly O_NOFOLLOW regular-file reads; never follows symlinks).
    public static func computeReferences(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]] = [:],
        candidateFiles: [String],
        changeKinds: [String: FileChangeKind] = [:],
        renameOldPaths: [String: String] = [:]
    ) -> BlastRadiusReport {
        let scannable = candidateFiles.filter { rel in
            !rel.isEmpty && !isCandidateExcludedFromScan(rel) && !isLikelyBinary(rel)
        }
        let truncatedScan = scannable.count > maxTrackedFilesToScan
        let scanList = Array(scannable.prefix(maxTrackedFilesToScan))

        var contents: [String: String] = [:]
        contents.reserveCapacity(min(scanList.count, 256))
        let deadline = Date().addingTimeInterval(2.0)
        var timedOut = false

        for relPath in scanList {
            if Date() >= deadline {
                timedOut = true
                break
            }
            guard let data = readRegularFileNoFollow(relativePath: relPath, inside: repoRoot, maxBytes: maxFileBytes),
                  !data.isEmpty,
                  !data.prefix(1024).contains(0)
            else { continue }
            contents[relPath] = String(decoding: data, as: UTF8.self)
        }

        return computeReferencesFromBlobs(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbolsByFile: modifiedSymbolsByFile,
            changeKinds: changeKinds,
            renameOldPaths: renameOldPaths,
            candidateFiles: scanList,
            blobContentsByPath: contents,
            scanWasTruncated: truncatedScan || timedOut
        )
    }

    private static func computeReferencesFromBlobs(
        repoRoot: String,
        scopeLabel: String,
        modifiedFiles: [String],
        modifiedSymbolsByFile: [String: [String]],
        changeKinds: [String: FileChangeKind],
        renameOldPaths: [String: String],
        candidateFiles: [String],
        blobContentsByPath: [String: String],
        scanWasTruncated: Bool
    ) -> BlastRadiusReport {
        let truncatedModified = modifiedFiles.count > maxModifiedFilesToTrace
        let targets = Array(modifiedFiles.prefix(maxModifiedFilesToTrace))

        struct TargetSpec {
            let file: String
            let oldPath: String?
            let changeKind: FileChangeKind
            let fileExactUTF8: [(bytes: [UInt8], label: String)]
            let asciiWordTokens: [String]
            let unicodeWordTokens: [String]
            let modifiedSymbols: [String]
        }

        let targetSpecs: [TargetSpec] = targets.map { path in
            let oldPath = renameOldPaths[path]
            var exact = referenceTokens(for: path).exact
            var word = referenceTokens(for: path).word
            if let oldPath {
                // Also trace callers still referencing the pre-rename path/module name!
                let oldToks = referenceTokens(for: oldPath)
                exact = Array(Set(exact + oldToks.exact))
                word = Array(Set(word + oldToks.word))
            }
            let exactUTF8 = exact.map { (Array($0.utf8), URL(fileURLWithPath: $0).lastPathComponent) }
            let asciiWords = word.filter { isPureASCIIIdentifier($0) }
            let unicodeWords = word.filter { !isPureASCIIIdentifier($0) }
            let syms = (modifiedSymbolsByFile[path] ?? []).filter { isUsefulSymbol($0) }
            return TargetSpec(
                file: path,
                oldPath: oldPath,
                changeKind: changeKinds[path] ?? .modified,
                fileExactUTF8: exactUTF8,
                asciiWordTokens: asciiWords,
                unicodeWordTokens: unicodeWords,
                modifiedSymbols: syms
            )
        }

        // Collect the global set of ASCII identifier tokens we actually care about so each candidate file
        // only hashes relevant tokens in ONE O(fileBytes) UTF-8 pass (50x faster than N*M Unicode String.range(of:)!).
        var interestingASCIIWords: Set<String> = []
        for spec in targetSpecs {
            interestingASCIIWords.formUnion(spec.modifiedSymbols)
            interestingASCIIWords.formUnion(spec.asciiWordTokens)
        }

        var refMatchesByTarget: [String: [String: Set<String>]] = [:]
        for t in targets { refMatchesByTarget[t] = [:] }

        let deadline = Date().addingTimeInterval(2.5)
        var timedOut = false

        for relPath in candidateFiles {
            if Date() >= deadline {
                timedOut = true
                break
            }
            guard !isCandidateExcludedFromScan(relPath),
                  let content = blobContentsByPath[relPath]
            else { continue }

            let contentBytes = Array(content.utf8)
            let matchedASCIIWords = extractPresentASCIIIdentifiers(in: contentBytes, filter: interestingASCIIWords)

            for spec in targetSpecs {
                if spec.file == relPath { continue }
                var matched: Set<String> = []

                for sym in spec.modifiedSymbols where matchedASCIIWords.contains(sym) {
                    matched.insert("\(sym)()")
                }
                for tok in spec.fileExactUTF8 where containsUTF8Bytes(contentBytes, needle: tok.bytes) {
                    matched.insert(tok.label)
                    break
                }
                for stem in spec.asciiWordTokens where matchedASCIIWords.contains(stem) {
                    matched.insert(stem)
                }
                for stem in spec.unicodeWordTokens where containsWholeWord(content, word: stem) {
                    matched.insert(stem)
                }

                if !matched.isEmpty {
                    refMatchesByTarget[spec.file, default: [:]][relPath, default: []].formUnion(matched)
                }
            }
        }

        var allReferencers: Set<String> = []
        var allModifiedSymbols: Set<String> = []
        var impacts: [BlastRadiusFileImpact] = []
        for spec in targetSpecs {
            allModifiedSymbols.formUnion(spec.modifiedSymbols)
            let byFile = refMatchesByTarget[spec.file] ?? [:]
            let refs: [BlastRadiusReference] = byFile.keys.sorted().map { refFile in
                BlastRadiusReference(file: refFile, matchedSymbols: Array(byFile[refFile] ?? []).sorted())
            }
            let refFileList = refs.map(\.file)
            allReferencers.formUnion(refFileList)
            impacts.append(
                BlastRadiusFileImpact(
                    modifiedFile: spec.file,
                    changeKind: spec.changeKind,
                    oldPath: spec.oldPath,
                    modifiedSymbols: spec.modifiedSymbols,
                    referencedBy: refFileList,
                    references: refs
                )
            )
        }
        // Zero-omission guarantee: even if modifiedFiles exceeds maxModifiedFilesToTrace, EVERY modified file
        // still appears in `impacts` so popover/CLI listings NEVER silently drop files #257+.
        if truncatedModified {
            for overflowPath in modifiedFiles.dropFirst(maxModifiedFilesToTrace) {
                let syms = (modifiedSymbolsByFile[overflowPath] ?? []).filter { isUsefulSymbol($0) }
                allModifiedSymbols.formUnion(syms)
                impacts.append(
                    BlastRadiusFileImpact(
                        modifiedFile: overflowPath,
                        changeKind: changeKinds[overflowPath] ?? .modified,
                        oldPath: renameOldPaths[overflowPath],
                        modifiedSymbols: syms,
                        referencedBy: [],
                        references: []
                    )
                )
            }
        }

        return BlastRadiusReport(
            repoRoot: repoRoot,
            scopeLabel: scopeLabel,
            modifiedFiles: modifiedFiles,
            modifiedSymbols: Array(allModifiedSymbols).sorted(),
            referencingFiles: Array(allReferencers).sorted(),
            impacts: impacts,
            truncated: truncatedModified || scanWasTruncated || timedOut
        )
    }

    /// Extracts a function/method/type declaration symbol from a single line across 12 languages.
    /// Uses precompiled linear regexes and caps line length at 512 chars to prevent ReDoS.
    public static func extractDeclarationSymbol(from rawLine: String) -> String? {
        let trimmedFull = rawLine.trimmingCharacters(in: .whitespaces)
        guard !trimmedFull.isEmpty,
              !trimmedFull.hasPrefix("//"),
              !trimmedFull.hasPrefix("#"),
              !trimmedFull.hasPrefix("*"),
              !trimmedFull.hasPrefix("/*")
        else { return nil }

        let trimmed = trimmedFull.count > 512 ? String(trimmedFull.prefix(512)) : trimmedFull
        let nsRange = NSRange(trimmed.startIndex..., in: trimmed)

        for regex in declarationRegexes {
            if let match = regex.firstMatch(in: trimmed, range: nsRange),
               match.numberOfRanges >= 2,
               let range = Range(match.range(at: 1), in: trimmed)
            {
                let sym = String(trimmed[range])
                if isUsefulSymbol(sym) {
                    return sym
                }
            }
        }
        return nil
    }

    /// Generates high-precision file/module reference tokens for a modified relative path.
    public static func referenceTokens(for relativePath: String) -> (exact: [String], word: [String]) {
        let url = URL(fileURLWithPath: relativePath)
        let filename = url.lastPathComponent
        let ext = url.pathExtension.lowercased()
        let stem = ext.isEmpty ? filename : String(filename.dropLast(ext.count + 1))
        let lowerStem = stem.lowercased()

        var exact: [String] = []
        if relativePath.contains("/") {
            exact.append(relativePath)
        }
        if !genericStemStoplist.contains(lowerStem) || !relativePath.contains("/") {
            if filename.count >= 4 {
                exact.append(filename)
            }
        }

        var word: [String] = []
        if codeExtensions.contains(ext),
           stem.count >= 4,
           !genericStemStoplist.contains(lowerStem)
        {
            word.append(stem)
        }
        return (Array(Set(exact)), Array(Set(word)))
    }

    // MARK: - Helpers

    private static func isUsefulSymbol(_ symbol: String) -> Bool {
        guard symbol.count >= 4 else { return false }
        return !genericSymbolStoplist.contains(symbol.lowercased())
    }

    private static func parseHunkHeader(_ line: String) -> (oldCount: Int, newStart: Int, newCount: Int, context: String)? {
        let nsRange = NSRange(line.startIndex..., in: line)
        guard let match = hunkHeaderRegex.firstMatch(in: line, range: nsRange),
              match.numberOfRanges >= 6,
              let newStartRange = Range(match.range(at: 3), in: line),
              let ctxRange = Range(match.range(at: 5), in: line),
              let newStart = Int(line[newStartRange])
        else { return nil }

        let oldCount: Int
        if match.range(at: 2).location != NSNotFound, let r = Range(match.range(at: 2), in: line) {
            oldCount = Int(line[r]) ?? 1
        } else {
            oldCount = 1
        }
        let newCount: Int
        if match.range(at: 4).location != NSNotFound, let r = Range(match.range(at: 4), in: line) {
            newCount = Int(line[r]) ?? 1
        } else {
            newCount = 1
        }
        return (oldCount, newStart, newCount, String(line[ctxRange]).trimmingCharacters(in: .whitespaces))
    }

    private static func stripDiffHeaderPath(_ raw: String) -> String {
        // Git appends a trailing tab `\t` only when a path contains spaces; strip only that single tab if present.
        if raw.hasSuffix("\t") {
            return String(raw.dropLast())
        }
        return raw
    }

    private static func unquoteGitHeaderPath(_ raw: String, expectedPrefix: String) -> String {
        var s = stripDiffHeaderPath(raw)
        if s.hasPrefix("\"") && s.hasSuffix("\"") && s.count >= 2 {
            s = String(s.dropFirst().dropLast())
        }
        if s.hasPrefix(expectedPrefix) {
            s = String(s.dropFirst(expectedPrefix.count))
        }
        return s
    }

    private static func findEnclosingSymbol(in lines: [String], aroundOneBasedLine: Int, isPython: Bool) -> String? {
        guard !lines.isEmpty else { return nil }
        let startIdx = min(max(0, aroundOneBasedLine - 1), lines.count - 1)
        let targetIndent = leadingSpaces(lines[startIdx])
        let minIdx = max(0, startIdx - 120)

        for idx in stride(from: startIdx, through: minIdx, by: -1) {
            let line = lines[idx]
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if isPython && idx < startIdx {
                let ind = leadingSpaces(line)
                if ind >= targetIndent && !trimmed.hasPrefix("def ") && !trimmed.hasPrefix("async def ") && !trimmed.hasPrefix("class ") {
                    continue
                }
            }
            if let sym = extractDeclarationSymbol(from: line) {
                return sym
            }
        }
        return nil
    }

    private static func leadingSpaces(_ line: String) -> Int {
        var count = 0
        for ch in line {
            if ch == " " { count += 1 }
            else if ch == "\t" { count += 4 }
            else { break }
        }
        return count
    }

    private static func containsWholeWord(_ haystack: String, word: String) -> Bool {
        var searchRange = haystack.startIndex..<haystack.endIndex
        while let range = haystack.range(of: word, range: searchRange) {
            let leftOK: Bool
            if range.lowerBound == haystack.startIndex {
                leftOK = true
            } else {
                let prev = haystack[haystack.index(before: range.lowerBound)]
                leftOK = !isIdentifierChar(prev)
            }
            let rightOK: Bool
            if range.upperBound == haystack.endIndex {
                rightOK = true
            } else {
                let next = haystack[range.upperBound]
                rightOK = !isIdentifierChar(next)
            }
            if leftOK && rightOK {
                return true
            }
            searchRange = range.upperBound..<haystack.endIndex
        }
        return false
    }

    private static func isIdentifierChar(_ c: Character) -> Bool {
        c.isLetter || c.isNumber || c == "_"
    }

    private static func isASCIIIdentByte(_ b: UInt8) -> Bool {
        (b >= 0x41 && b <= 0x5A) // A-Z
            || (b >= 0x61 && b <= 0x7A) // a-z
            || (b >= 0x30 && b <= 0x39) // 0-9
            || b == 0x5F // _
    }

    private static func isPureASCIIIdentifier(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.allSatisfy { isASCIIIdentByte($0) }
    }

    /// Single linear O(fileBytes) UTF-8 pass collecting ONLY ASCII identifiers present in `filter` (zero Unicode overhead).
    private static func extractPresentASCIIIdentifiers(in bytes: [UInt8], filter: Set<String>) -> Set<String> {
        guard !filter.isEmpty, !bytes.isEmpty else { return [] }
        var minLen = Int.max
        var maxLen = 0
        var firstByteMask: [Bool] = Array(repeating: false, count: 128)
        for w in filter {
            let len = w.utf8.count
            if len < minLen { minLen = len }
            if len > maxLen { maxLen = len }
            if let first = w.utf8.first, first < 128 {
                firstByteMask[Int(first)] = true
            }
        }

        var found: Set<String> = []
        let n = bytes.count
        var i = 0
        while i < n {
            if !isASCIIIdentByte(bytes[i]) {
                i += 1
                continue
            }
            let start = i
            i += 1
            while i < n && isASCIIIdentByte(bytes[i]) {
                i += 1
            }
            // Reject identifier directly touching a non-ASCII UTF-8 lead/continuation byte (respects whole-word boundary).
            if start > 0 && bytes[start - 1] >= 0x80 { continue }
            if i < n && bytes[i] >= 0x80 { continue }
            let len = i - start
            guard len >= minLen, len <= maxLen else { continue }
            let firstByte = bytes[start]
            guard firstByte < 128 && firstByteMask[Int(firstByte)] else { continue }
            let word = String(decoding: bytes[start..<i], as: UTF8.self)
            if filter.contains(word) {
                found.insert(word)
                if found.count == filter.count { break }
            }
        }
        return found
    }

    /// Fast raw UTF-8 byte substring search (avoids Swift String Unicode grapheme normalization overhead).
    private static func containsUTF8Bytes(_ haystack: [UInt8], needle: [UInt8]) -> Bool {
        let m = needle.count
        let n = haystack.count
        guard m > 0, m <= n else { return false }
        let first = needle[0]
        let lastOffset = m - 1
        let lastByte = needle[lastOffset]
        let limit = n - m
        var i = 0
        while i <= limit {
            if haystack[i] == first && haystack[i + lastOffset] == lastByte {
                var j = 1
                while j < lastOffset && haystack[i + j] == needle[j] {
                    j += 1
                }
                if j >= lastOffset {
                    return true
                }
            }
            i += 1
        }
        return false
    }

    private static func isStrictBakPath(_ relPath: String) -> Bool {
        relPath.lowercased().hasSuffix(".bak")
    }

    private static func isCandidateExcludedFromScan(_ relPath: String) -> Bool {
        let lower = relPath.lowercased()
        if lower.hasSuffix(".bak") || lower.contains(".bak-") { return true }
        if lower.hasPrefix(".build/") || lower.hasPrefix("node_modules/") || lower.hasPrefix(".venv/") { return true }
        return false
    }

    private static func isLikelyBinary(_ relPath: String) -> Bool {
        let ext = URL(fileURLWithPath: relPath).pathExtension.lowercased()
        return binaryExtensions.contains(ext)
    }

    private static func readSourceTextSafely(repoRoot: String, headRef: String, relativePath: String) -> String? {
        guard (try? DiffViewerLauncher.validateRelativePath(relativePath, inside: repoRoot)) != nil else {
            return nil
        }
        if !headRef.isEmpty {
            let spec = (headRef == DiffViewerLauncher.stagedHeadSentinel) ? ":\(relativePath)" : "\(headRef):\(relativePath)"
            if let data = runGitData(repoRoot: repoRoot, args: ["show", "--no-textconv", spec], maxBytes: maxFileBytes),
               !data.prefix(1024).contains(0)
            {
                return String(decoding: data, as: UTF8.self)
            }
            return nil
        }
        guard let data = readRegularFileNoFollow(relativePath: relativePath, inside: repoRoot, maxBytes: maxFileBytes),
              !data.prefix(1024).contains(0)
        else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    private static func readRegularFileNoFollow(relativePath: String, inside repoRoot: String, maxBytes: Int) -> Data? {
        guard let fileURL = try? DiffViewerLauncher.validateRelativePath(relativePath, inside: repoRoot) else {
            return nil
        }
        let fd = open(fileURL.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        defer { _ = close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0,
              st.st_size <= off_t(maxBytes)
        else { return nil }

        let targetLen = Int(st.st_size)
        var buffer = Data(count: targetLen)
        var totalRead = 0
        let ok = buffer.withUnsafeMutableBytes { rawBuf -> Bool in
            guard let ptr = rawBuf.baseAddress else { return false }
            while totalRead < targetLen {
                let n = read(fd, ptr.advanced(by: totalRead), targetLen - totalRead)
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if n == 0 { break }
                totalRead += n
            }
            return true
        }
        guard ok else { return nil }
        if totalRead < targetLen {
            buffer.removeSubrange(totalRead..<targetLen)
        }
        return buffer
    }

    // MARK: - Immutable Git Tree & Batch Blob Loader

    private struct CandidateBlobSet {
        let orderedPaths: [String]
        let contents: [String: String]
        let truncated: Bool
    }

    private static func loadImmutableCandidateBlobs(repoRoot: String, headRef: String) -> CandidateBlobSet? {
        guard !headRef.isEmpty else { return nil }

        struct TreeEntry {
            let path: String
            let oid: String
            let knownSize: Int?
        }

        var entries: [TreeEntry] = []
        if headRef == DiffViewerLauncher.stagedHeadSentinel {
            guard let data = runGitData(repoRoot: repoRoot, args: ["ls-files", "-s", "-z"], maxBytes: maxGitOutputBytes) else {
                return nil
            }
            for token in splitNUL(data) {
                // Format: "<mode> <oid> <stage>\t<path>"
                guard let tabIdx = token.firstIndex(of: "\t") else { continue }
                let meta = token[..<tabIdx].split(separator: " ")
                guard meta.count >= 3 else { continue }
                let mode = meta[0]
                let oid = String(meta[1])
                let stage = meta[2]
                guard (mode == "100644" || mode == "100755"), stage == "0" else { continue }
                let path = String(token[token.index(after: tabIdx)...])
                guard !path.isEmpty, !isCandidateExcludedFromScan(path), !isLikelyBinary(path) else { continue }
                entries.append(TreeEntry(path: path, oid: oid, knownSize: nil))
            }
        } else {
            guard let data = runGitData(repoRoot: repoRoot, args: ["ls-tree", "-r", "-l", "-z", headRef], maxBytes: maxGitOutputBytes) else {
                return nil
            }
            for token in splitNUL(data) {
                // Format: "<mode> <type> <oid> <size>\t<path>"
                guard let tabIdx = token.firstIndex(of: "\t") else { continue }
                let meta = token[..<tabIdx].split(separator: " ", omittingEmptySubsequences: true)
                guard meta.count >= 4 else { continue }
                let mode = meta[0]
                let objType = meta[1]
                let oid = String(meta[2])
                let sizeVal = Int(meta[3]) ?? -1
                guard (mode == "100644" || mode == "100755"), objType == "blob", sizeVal > 0, sizeVal <= maxFileBytes else {
                    continue
                }
                let path = String(token[token.index(after: tabIdx)...])
                guard !path.isEmpty, !isCandidateExcludedFromScan(path), !isLikelyBinary(path) else { continue }
                entries.append(TreeEntry(path: path, oid: oid, knownSize: sizeVal))
            }
        }

        let truncated = entries.count > maxTrackedFilesToScan
        let selected = Array(entries.prefix(maxTrackedFilesToScan))
        let orderedPaths = selected.map(\.path)
        guard !selected.isEmpty else {
            return CandidateBlobSet(orderedPaths: [], contents: [:], truncated: truncated)
        }

        // Batch read immutable blobs in chunks so even 1,500 files finish in a handful of milliseconds.
        var contents: [String: String] = [:]
        contents.reserveCapacity(selected.count)
        let chunkSize = 200
        var offset = 0
        while offset < selected.count {
            let end = min(selected.count, offset + chunkSize)
            let chunk = Array(selected[offset..<end])
            let stdinPayload = chunk.map { "\($0.oid)\n" }.joined()
            if let batchOut = runGitData(
                repoRoot: repoRoot,
                args: ["cat-file", "--batch"],
                stdinData: Data(stdinPayload.utf8),
                maxBytes: maxBatchOutputBytes
            ) {
                parseCatFileBatchOutput(batchOut, entries: chunk.map(\.path), into: &contents)
            }
            offset = end
        }
        return CandidateBlobSet(orderedPaths: orderedPaths, contents: contents, truncated: truncated)
    }

    private static func parseCatFileBatchOutput(
        _ data: Data,
        entries: [String],
        into contents: inout [String: String]
    ) {
        let bytes = Array(data)
        var cursor = 0
        var idx = 0
        while cursor < bytes.count && idx < entries.count {
            guard let nl = bytes[cursor...].firstIndex(of: 0x0A) else { break }
            let header = String(decoding: bytes[cursor..<nl], as: UTF8.self)
            cursor = nl + 1
            let path = entries[idx]
            idx += 1

            if header.hasSuffix(" missing") || header.hasSuffix(" ambiguous") {
                continue
            }
            let parts = header.split(separator: " ")
            guard parts.count >= 3, let size = Int(parts[2]), size >= 0 else {
                break
            }
            guard cursor + size <= bytes.count else {
                break
            }
            if parts[1] == "blob", size > 0, size <= maxFileBytes {
                let slice = bytes[cursor..<(cursor + size)]
                if !slice.prefix(1024).contains(0) {
                    contents[path] = String(decoding: slice, as: UTF8.self)
                }
            }
            cursor += size
            if cursor < bytes.count && bytes[cursor] == 0x0A {
                cursor += 1
            }
        }
    }

    // MARK: - Hardened Git Scope & Commit Collection

    private static func gitTopLevel(at dir: String) -> String? {
        guard let out = runGitString(repoRoot: dir, args: ["rev-parse", "--show-toplevel"]) else {
            return nil
        }
        let trimmed = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func resolveCommitSHA(repoRoot: String, ref: String) -> String? {
        guard let out = runGitString(repoRoot: repoRoot, args: ["rev-parse", "--verify", "--end-of-options", "\(ref)^{commit}"]) else {
            return nil
        }
        let sha = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return sha.count >= 40 ? sha : nil
    }

    private static func resolveMergeBase(repoRoot: String, baseRef: String, headSHA: String) -> String? {
        guard let out = runGitString(repoRoot: repoRoot, args: ["merge-base", baseRef, headSHA]) else {
            return nil
        }
        let sha = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return sha.count >= 40 ? sha : nil
    }

    private static func resolveDefaultBaseBranch(repoRoot: String) -> String? {
        if let sym = runGitString(repoRoot: repoRoot, args: ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]) {
            let trimmed = sym.trimmingCharacters(in: .whitespacesAndNewlines)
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

    private static func collectSliceCommits(
        repoRoot: String,
        baseRef: String,
        headRef: String,
        maxModifiedFiles: Int
    ) -> [SliceCommitInfo] {
        guard headRef != DiffViewerLauncher.stagedHeadSentinel, !headRef.isEmpty else {
            return []
        }
        // Use -m --first-parent --root -z with strict record framing (\x1e<40-hex-SHA>\x1f<subject>\x00)
        // so merge commits report their real changed files, root commits work even with log.showRoot=false,
        // and no filename containing \u{1F} or Korean/UTF-8 characters can spoof a commit header.
        let gitArgs: [String]
        if baseRef.isEmpty {
            gitArgs = ["log", "-n", "1", "-m", "--first-parent", "--root", "-z", "--format=%x1e%H%x1f%s%x00", "--name-only", headRef]
        } else {
            gitArgs = ["log", "--reverse", "-m", "--first-parent", "-z", "--format=%x1e%H%x1f%s%x00", "--name-only", "\(baseRef)..\(headRef)"]
        }
        guard let data = runGitData(repoRoot: repoRoot, args: gitArgs, maxBytes: maxGitOutputBytes), !data.isEmpty else {
            return []
        }

        var commits: [SliceCommitInfo] = []
        var curSHA = ""
        var curSubject = ""
        var curFiles: [String] = []
        let limit = max(1, maxModifiedFiles)

        func flushCurrent() {
            guard !curSHA.isEmpty else { return }
            let uniqueFiles = Array(Set(curFiles.filter { !$0.isEmpty })).sorted()
            let genCount = uniqueFiles.filter { ApprovalSlicePolicy.isGeneratedPath($0) }.count
            let humanCount = uniqueFiles.count - genCount
            commits.append(
                SliceCommitInfo(
                    shortSHA: String(curSHA.prefix(7)),
                    subject: curSubject,
                    workTag: ApprovalSlicePolicy.parseWorkSliceTag(from: curSubject),
                    files: uniqueFiles,
                    humanFileCount: humanCount,
                    generatedFileCount: genCount,
                    exceedsBudget: humanCount > limit
                )
            )
            curSHA = ""
            curSubject = ""
            curFiles = []
        }

        for rawToken in splitNUL(data) {
            var stripped = rawToken
            while stripped.hasPrefix("\n") {
                stripped.removeFirst()
            }
            if stripped.isEmpty { continue }

            if stripped.hasPrefix("\u{1E}") {
                let afterRS = String(stripped.dropFirst())
                let headerPart: String
                let trailingFile: String
                if let nlIdx = afterRS.firstIndex(of: "\n") {
                    headerPart = String(afterRS[..<nlIdx])
                    var rest = String(afterRS[afterRS.index(after: nlIdx)...])
                    while rest.hasPrefix("\n") { rest.removeFirst() }
                    trailingFile = rest
                } else {
                    headerPart = afterRS
                    trailingFile = ""
                }
                if let sepIdx = headerPart.firstIndex(of: "\u{1F}") {
                    let candidateSHA = String(headerPart[..<sepIdx])
                    let subject = String(headerPart[headerPart.index(after: sepIdx)...])
                    if isHexSHA(candidateSHA) {
                        flushCurrent()
                        curSHA = candidateSHA
                        curSubject = subject
                        if !trailingFile.isEmpty {
                            curFiles.append(trailingFile)
                        }
                        continue
                    }
                }
            }
            if !curSHA.isEmpty {
                curFiles.append(stripped)
            }
        }
        flushCurrent()
        return commits
    }

    private struct NameStatusParsed {
        let files: [String]
        let changeKinds: [String: FileChangeKind]
        let renameOldPaths: [String: String]
    }

    private static func parseNameStatusZ(_ data: Data) -> NameStatusParsed {
        let tokens = splitNUL(data)
        var files: [String] = []
        var kinds: [String: FileChangeKind] = [:]
        var renames: [String: String] = [:]
        var i = 0
        while i < tokens.count {
            let statusToken = tokens[i]
            i += 1
            guard !statusToken.isEmpty else { continue }
            let code = statusToken.first ?? "?"
            if code == "R" || code == "C" {
                guard i + 1 < tokens.count else { break }
                let oldPath = tokens[i]
                let newPath = tokens[i + 1]
                i += 2
                if !newPath.isEmpty {
                    files.append(newPath)
                    kinds[newPath] = (code == "R") ? .renamed : .added
                    if code == "R" && !oldPath.isEmpty {
                        renames[newPath] = oldPath
                    }
                }
            } else {
                guard i < tokens.count else { break }
                let path = tokens[i]
                i += 1
                if !path.isEmpty {
                    files.append(path)
                    switch code {
                    case "A": kinds[path] = .added
                    case "M", "T": kinds[path] = .modified
                    case "D": kinds[path] = .deleted
                    default: kinds[path] = .unknown
                    }
                }
            }
        }
        return NameStatusParsed(files: files, changeKinds: kinds, renameOldPaths: renames)
    }

    private struct CollectedDiffScope {
        let scopeLabel: String
        let baseRef: String
        let headRef: String
        let files: [String]
        let changeKinds: [String: FileChangeKind]
        let renameOldPaths: [String: String]
        let diffText: String
    }

    private static func collectModifiedFilesAndDiff(
        repoRoot: String,
        commandSummary: String,
        isCommitSigning: Bool,
        scope: BlastScope = .auto,
        includeDiffText: Bool = true
    ) -> CollectedDiffScope {
        let headSHA = resolveCommitSHA(repoRoot: repoRoot, ref: "HEAD")

        func collectStaged() -> CollectedDiffScope {
            let base = headSHA ?? ""
            if let nsData = runGitData(repoRoot: repoRoot, args: ["diff", "--cached", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z"], maxBytes: maxGitOutputBytes) {
                let parsed = parseNameStatusZ(nsData)
                if !parsed.files.isEmpty {
                    let diff = includeDiffText
                        ? (runGitString(repoRoot: repoRoot, args: ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U0"]) ?? "")
                        : ""
                    return CollectedDiffScope(
                        scopeLabel: "커밋 스테이지",
                        baseRef: base,
                        headRef: DiffViewerLauncher.stagedHeadSentinel,
                        files: parsed.files,
                        changeKinds: parsed.changeKinds,
                        renameOldPaths: parsed.renameOldPaths,
                        diffText: diff
                    )
                }
            }
            return CollectedDiffScope(
                scopeLabel: "커밋 스테이지",
                baseRef: base,
                headRef: DiffViewerLauncher.stagedHeadSentinel,
                files: [],
                changeKinds: [:],
                renameOldPaths: [:],
                diffText: ""
            )
        }

        func collectHead() -> CollectedDiffScope {
            guard let head = headSHA else {
                return CollectedDiffScope(scopeLabel: "최신 커밋", baseRef: "", headRef: "", files: [], changeKinds: [:], renameOldPaths: [:], diffText: "")
            }
            let parentSHA = resolveCommitSHA(repoRoot: repoRoot, ref: "\(head)^1") ?? ""
            if let nsData = runGitData(repoRoot: repoRoot, args: ["show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv", "--pretty=", "-M", "--name-status", "-z", head], maxBytes: maxGitOutputBytes) {
                let parsed = parseNameStatusZ(nsData)
                if !parsed.files.isEmpty {
                    let diff = includeDiffText
                        ? (runGitString(repoRoot: repoRoot, args: ["show", "-m", "--first-parent", "--root", "--no-ext-diff", "--no-textconv", "--no-color", "--format=", "-M", "-U0", head]) ?? "")
                        : ""
                    return CollectedDiffScope(
                        scopeLabel: "최신 커밋",
                        baseRef: parentSHA,
                        headRef: head,
                        files: parsed.files,
                        changeKinds: parsed.changeKinds,
                        renameOldPaths: parsed.renameOldPaths,
                        diffText: diff
                    )
                }
            }
            return CollectedDiffScope(scopeLabel: "최신 커밋", baseRef: parentSHA, headRef: head, files: [], changeKinds: [:], renameOldPaths: [:], diffText: "")
        }

        func collectUnpushed(allowFallbackToHead: Bool) -> CollectedDiffScope {
            guard let head = headSHA else {
                return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: "", headRef: "", files: [], changeKinds: [:], renameOldPaths: [:], diffText: "")
            }

            // 1. If an upstream tracking branch `@{u}` exists, NEVER fall through to `origin/main` when already pushed!
            if let upstreamSHA = resolveCommitSHA(repoRoot: repoRoot, ref: "@{u}") {
                let baseSHA = resolveMergeBase(repoRoot: repoRoot, baseRef: upstreamSHA, headSHA: head) ?? upstreamSHA
                if baseSHA == head {
                    return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: baseSHA, headRef: head, files: [], changeKinds: [:], renameOldPaths: [:], diffText: "")
                }
                if let nsData = runGitData(repoRoot: repoRoot, args: ["diff", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z", "\(baseSHA)..\(head)"], maxBytes: maxGitOutputBytes) {
                    let parsed = parseNameStatusZ(nsData)
                    if !parsed.files.isEmpty {
                        let diff = includeDiffText
                            ? (runGitString(repoRoot: repoRoot, args: ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U0", "\(baseSHA)..\(head)"]) ?? "")
                            : ""
                        return CollectedDiffScope(
                            scopeLabel: "미푸시 커밋",
                            baseRef: baseSHA,
                            headRef: head,
                            files: parsed.files,
                            changeKinds: parsed.changeKinds,
                            renameOldPaths: parsed.renameOldPaths,
                            diffText: diff
                        )
                    }
                }
                return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: baseSHA, headRef: head, files: [], changeKinds: [:], renameOldPaths: [:], diffText: "")
            }

            // 2. No upstream configured: compare against resolved merge-base with default branch (`origin/HEAD` -> `origin/main` -> `origin/master` -> `main` -> `master`).
            if let defaultBranch = resolveDefaultBaseBranch(repoRoot: repoRoot),
               let baseSHA = resolveMergeBase(repoRoot: repoRoot, baseRef: defaultBranch, headSHA: head)
            {
                if baseSHA != head,
                   let nsData = runGitData(repoRoot: repoRoot, args: ["diff", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z", "\(baseSHA)..\(head)"], maxBytes: maxGitOutputBytes)
                {
                    let parsed = parseNameStatusZ(nsData)
                    if !parsed.files.isEmpty {
                        let diff = includeDiffText
                            ? (runGitString(repoRoot: repoRoot, args: ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M", "-U0", "\(baseSHA)..\(head)"]) ?? "")
                            : ""
                        return CollectedDiffScope(
                            scopeLabel: "브랜치 변경",
                            baseRef: baseSHA,
                            headRef: head,
                            files: parsed.files,
                            changeKinds: parsed.changeKinds,
                            renameOldPaths: parsed.renameOldPaths,
                            diffText: diff
                        )
                    }
                }
            }

            if allowFallbackToHead {
                return collectHead()
            }
            return CollectedDiffScope(scopeLabel: "미푸시 커밋", baseRef: "", headRef: "", files: [], changeKinds: [:], renameOldPaths: [:], diffText: "")
        }

        switch scope {
        case .staged:
            return collectStaged()
        case .head:
            return collectHead()
        case .unpushed:
            return collectUnpushed(allowFallbackToHead: false)
        case .auto:
            let lowerCmd = commandSummary.lowercased()
            let wantsStaged = isCommitSigning || lowerCmd.contains("commit")
            if wantsStaged {
                let staged = collectStaged()
                if !staged.files.isEmpty { return staged }
                return collectHead()
            } else {
                let unpushed = collectUnpushed(allowFallbackToHead: false)
                if !unpushed.files.isEmpty { return unpushed }
                return collectHead()
            }
        }
    }

    private static func listTrackedFiles(repoRoot: String) -> [String] {
        guard let data = runGitData(repoRoot: repoRoot, args: ["ls-files", "-z"], maxBytes: maxGitOutputBytes) else {
            return []
        }
        return splitNUL(data).filter { !$0.isEmpty }
    }

    private static func splitNUL(_ data: Data) -> [String] {
        guard !data.isEmpty else { return [] }
        var out: [String] = []
        var start = data.startIndex
        while start < data.endIndex {
            if let zeroIdx = data[start...].firstIndex(of: 0) {
                if zeroIdx > start {
                    out.append(String(decoding: data[start..<zeroIdx], as: UTF8.self))
                }
                start = data.index(after: zeroIdx)
            } else {
                out.append(String(decoding: data[start..<data.endIndex], as: UTF8.self))
                break
            }
        }
        return out
    }

    private static func isHexSHA(_ s: String) -> Bool {
        guard s.count == 40 || s.count == 64 else { return false }
        return s.unicodeScalars.allSatisfy { sc in
            (sc.value >= 0x30 && sc.value <= 0x39)
                || (sc.value >= 0x61 && sc.value <= 0x66)
                || (sc.value >= 0x41 && sc.value <= 0x46)
        }
    }

    private final class LockedDataBox: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()

        func set(_ newData: Data) {
            lock.lock()
            data = newData
            lock.unlock()
        }

        func get() -> Data {
            lock.lock()
            defer { lock.unlock() }
            return data
        }
    }

    private static func runGitString(repoRoot: String, args: [String], maxBytes: Int = maxGitOutputBytes) -> String? {
        guard let data = runGitData(repoRoot: repoRoot, args: args, maxBytes: maxBytes) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    private static func runGitData(
        repoRoot: String,
        args: [String],
        stdinData: Data? = nil,
        maxBytes: Int
    ) -> Data? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        proc.arguments = [
            "-C", repoRoot,
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            "-c", "core.quotePath=false",
            "-c", "color.ui=never",
            "-c", "diff.external=",
            "-c", "protocol.ext.allow=never",
            "--no-optional-locks",
        ] + args

        var env = ProcessInfo.processInfo.environment
        for key in dangerousGitEnvKeys {
            env.removeValue(forKey: key)
        }
        proc.environment = env

        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice

        var inPipe: Pipe?
        if stdinData != nil {
            let p = Pipe()
            proc.standardInput = p
            inPipe = p
        }

        do {
            try proc.run()
        } catch {
            return nil
        }

        if let stdinData, let p = inPipe {
            DispatchQueue.global(qos: .userInitiated).async {
                let fd = p.fileHandleForWriting.fileDescriptor
                if fd >= 0 {
                    _ = fcntl(fd, F_SETNOSIGPIPE, 1)
                }
                try? p.fileHandleForWriting.write(contentsOf: stdinData)
                try? p.fileHandleForWriting.close()
            }
        }

        let box = LockedDataBox()
        let readDone = DispatchSemaphore(value: 0)
        let readerQueue = DispatchQueue(label: "com.coralstay.enclave-ssh-queue.git-pipe-reader", qos: .userInitiated)
        readerQueue.async {
            var collected = Data()
            while true {
                guard let chunk = try? outPipe.fileHandleForReading.read(upToCount: 65_536), !chunk.isEmpty else {
                    break
                }
                if collected.count < maxBytes {
                    let rem = maxBytes - collected.count
                    if chunk.count <= rem {
                        collected.append(chunk)
                    } else {
                        collected.append(chunk.prefix(rem))
                    }
                }
            }
            box.set(collected)
            readDone.signal()
        }

        let deadline = Date().addingTimeInterval(gitTimeoutSeconds)
        while proc.isRunning && Date() < deadline {
            usleep(5_000)
        }
        if proc.isRunning {
            proc.terminate()
            let killDeadline = Date().addingTimeInterval(0.2)
            while proc.isRunning && Date() < killDeadline {
                usleep(5_000)
            }
            if proc.isRunning {
                _ = kill(proc.processIdentifier, SIGKILL)
            }
            proc.waitUntilExit()
            _ = readDone.wait(timeout: .now() + 0.5)
            return nil
        }
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        guard readDone.wait(timeout: .now() + 2.0) == .success else { return nil }
        return box.get()
    }
}
