// ---
// title: PeerGitContextResolver
// description: 서브프로세스 없는 .git 메타데이터 파싱·안전 URL 변환·결정론적 1줄 사유 조립 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 승인 카드에 표시할 1줄 Git 사유 요약과 원격 저장소·세션 링크 조립 로직을
//   커널 프로세스 검사 코드에서 분리해 순수 단위 테스트와 보안 경계 감사를 쉽게 만든다.
// [동작] .git/HEAD·config·logs/HEAD 파일을 직접 읽어 브랜치·커밋·웹 URL을 추출하며 평문 채팅 로그는 열람하지 않는다.
// [확인] Tests/EnclaveSSHQueueCoreTests/IdentityAndReasonContextTests.swift의 사유·URL·링크 테스트로 검증한다.
// [한계] reflog가 비활성화된 저장소에서는 최신 커밋 제목 대신 명령 요약으로 폴백한다.

import Foundation

extension PeerProcessInspector {
    public struct GitRepoContext: Equatable, Sendable {
        public let repoLabel: String
        public let branch: String
        public let remoteWebURL: String
        public let latestCommitSubject: String
    }

    /// Validates that a URL uses an allowlisted safe scheme (`https`, `http`, `file`) and has no control chars.
    public static func sanitizeLinkURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("\n"),
              !trimmed.contains("\r"),
              let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              ["https", "http", "file"].contains(scheme)
        else { return "" }
        return trimmed
    }

    /// Converts common Git SSH/HTTPS remote URLs into a safe browsable HTTPS URL.
    public static func remoteToWebURL(_ remoteURL: String, branch: String = "") -> String {
        let trimmed = remoteURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        var baseURL = ""
        if trimmed.hasPrefix("git@"), let colonIndex = trimmed.firstIndex(of: ":") {
            let host = String(trimmed[trimmed.index(trimmed.startIndex, offsetBy: 4)..<colonIndex])
            var repoPath = String(trimmed[trimmed.index(after: colonIndex)...])
            if repoPath.hasSuffix(".git") { repoPath = String(repoPath.dropLast(4)) }
            if !host.isEmpty && !repoPath.isEmpty {
                baseURL = "https://\(host)/\(repoPath)"
            }
        } else if trimmed.hasPrefix("https://") || trimmed.hasPrefix("http://") {
            baseURL = trimmed.hasSuffix(".git") ? String(trimmed.dropLast(4)) : trimmed
        } else if trimmed.hasPrefix("ssh://git@") {
            let remainder = String(trimmed.dropFirst("ssh://git@".count))
            baseURL = "https://" + (remainder.hasSuffix(".git") ? String(remainder.dropLast(4)) : remainder)
        }
        guard !baseURL.isEmpty else { return "" }
        let safeBase = sanitizeLinkURL(baseURL)
        guard !safeBase.isEmpty else { return "" }
        if !branch.isEmpty && !branch.contains(" ") && !branch.contains("..") {
            return "\(safeBase)/tree/\(branch)"
        }
        return safeBase
    }

    /// Reads `.git/HEAD`, `.git/config`, and `.git/logs/HEAD` tail with zero subprocesses.
    public static func resolveGitContext(workingDirectory: String) -> GitRepoContext {
        guard !workingDirectory.isEmpty,
              let (repoRoot, gitDir) = locateGitDirectory(startingAt: URL(fileURLWithPath: workingDirectory))
        else {
            return GitRepoContext(repoLabel: "", branch: "", remoteWebURL: "", latestCommitSubject: "")
        }

        let repoLabel = repoRoot.lastPathComponent
        let branch = parseBranchFromHeadFile(at: gitDir.appendingPathComponent("HEAD"))
        let configDirectory = resolveGitConfigDirectory(gitDir: gitDir)
        var remoteWebURL = ""
        if let configText = try? String(contentsOf: configDirectory.appendingPathComponent("config"), encoding: .utf8) {
            let originURL = parseOriginRemoteURL(gitConfigText: configText)
            remoteWebURL = remoteToWebURL(originURL, branch: branch)
        }
        let latestCommit = parseLatestCommitFromReflog(reflogURL: gitDir.appendingPathComponent("logs/HEAD"))
        return GitRepoContext(
            repoLabel: repoLabel,
            branch: branch,
            remoteWebURL: remoteWebURL,
            latestCommitSubject: latestCommit
        )
    }

    /// Resolves Antigravity's local `transcript.jsonl` file link with path-traversal protection.
    /// Never reads or extracts plaintext user chat prompts (`promptSummary` is always empty).
    public static func resolveAntigravitySessionContext(
        conversationID: String,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> (promptSummary: String, transcriptURL: String) {
        guard isSafeSessionToken(conversationID) else { return ("", "") }
        let logURL = homeDirectory
            .appendingPathComponent(".gemini/antigravity-cli/brain", isDirectory: true)
            .appendingPathComponent(conversationID, isDirectory: true)
            .appendingPathComponent(".system_generated/logs/transcript.jsonl")
        guard FileManager.default.fileExists(atPath: logURL.path) else { return ("", "") }
        return ("", logURL.absoluteString)
    }

    /// Resolves Claude Code's local session `.jsonl` file link with path-traversal protection.
    /// Never reads or extracts plaintext user chat prompts (`promptSummary` is always empty).
    public static func resolveClaudeSessionContext(
        sessionID: String,
        workingDirectory: String = "",
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> (promptSummary: String, transcriptURL: String) {
        guard isSafeSessionToken(sessionID) else { return ("", "") }
        let projectsRoot = homeDirectory.appendingPathComponent(".claude/projects", isDirectory: true)
        if let directURL = directClaudeSessionLogURL(
            projectsRoot: projectsRoot,
            workingDirectory: workingDirectory,
            sessionID: sessionID
        ) {
            return ("", directURL.absoluteString)
        }
        guard let projectDirectories = try? FileManager.default.contentsOfDirectory(
            at: projectsRoot,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else { return ("", "") }

        for projectDirectory in projectDirectories.prefix(64) {
            let candidateURL = projectDirectory.appendingPathComponent("\(sessionID).jsonl")
            if FileManager.default.fileExists(atPath: candidateURL.path) {
                return ("", candidateURL.absoluteString)
            }
        }
        return ("", "")
    }

    /// Returns true when the command is a read-only remote Git sync (`fetch`, `pull`, `ls-remote`, `clone`).
    public static func isReadOnlyRemoteGitCommand(_ commandSummary: String) -> Bool {
        let tokens = commandSummary.split(whereSeparator: \.isWhitespace).map(String.init)
        guard tokens.first == "git", let subcommand = extractGitSubcommand(from: tokens) else {
            return false
        }
        if ["fetch", "pull", "ls-remote", "clone"].contains(subcommand) {
            return true
        }
        if subcommand == "remote" {
            return tokens.contains("update") || tokens.contains("show")
        }
        return false
    }

    /// Extracts the commit subject currently being signed from `git commit -m "..."` or recent `.git/COMMIT_EDITMSG`.
    public static func extractPendingCommitSubject(
        commandSummary: String,
        workingDirectory: String = ""
    ) -> String {
        let tokens = commandSummary.split(whereSeparator: \.isWhitespace).map(String.init)
        guard tokens.first == "git", extractGitSubcommand(from: tokens) == "commit" else {
            return ""
        }
        if let inlineMessage = extractInlineCommitMessage(from: commandSummary), !inlineMessage.isEmpty {
            return clipOneLine(inlineMessage, maxLength: 72)
        }
        guard !workingDirectory.isEmpty,
              let (_, gitDir) = locateGitDirectory(startingAt: URL(fileURLWithPath: workingDirectory))
        else { return "" }
        return readRecentCommitEditMessage(at: gitDir.appendingPathComponent("COMMIT_EDITMSG"))
    }

    /// Composes a strictly deterministic 1-line Git approval summary (zero LLM, ignores plaintext chat prompts
    /// and untrusted caller-supplied reasons).
    public static func buildReasonSummary(
        explicitReason _: String = "",
        llmPrompt _: String = "",
        gitRepo: String,
        gitBranch: String,
        gitCommit: String,
        commandSummary: String,
        blastRadius: BlastRadiusReport? = nil,
        workingDirectory: String = ""
    ) -> String {
        let repoPart = (!gitRepo.isEmpty && !gitBranch.isEmpty) ? "\(gitRepo) (\(gitBranch))" : gitRepo
        var summaryParts: [String] = []
        if !repoPart.isEmpty { summaryParts.append(repoPart) }

        let isReadOnlySync = isReadOnlyRemoteGitCommand(commandSummary)
        if isReadOnlySync {
            summaryParts.append("원격 동기화 · \(commandSummary)")
            return clipOneLine(summaryParts.joined(separator: " · "), maxLength: 160)
        }

        let pendingSubject = extractPendingCommitSubject(
            commandSummary: commandSummary,
            workingDirectory: workingDirectory
        )
        if !pendingSubject.isEmpty {
            summaryParts.append(pendingSubject)
        } else if let unpushedSummary = summarizeUnpushedCommitSubject(from: blastRadius) {
            summaryParts.append(unpushedSummary)
        } else if !gitCommit.isEmpty {
            summaryParts.append(gitCommit)
        } else if !commandSummary.isEmpty {
            summaryParts.append(commandSummary)
        }

        if let report = blastRadius, !report.compactScopeSummary.isEmpty {
            summaryParts.append(report.compactScopeSummary)
        }
        return clipOneLine(summaryParts.joined(separator: " · "), maxLength: 160)
    }

    /// Re-evaluates the latest deterministic 1-line Git reason summary and repository web URL
    /// for a still-waiting peer without reading plaintext chat transcripts.
    public static func refreshReasonAndLink(
        workingDirectory: String,
        commandSummary: String,
        sessionLinkURL _: String = "",
        existingReason: String,
        existingContextLink: String,
        blastRadius: BlastRadiusReport? = nil
    ) -> (reasonSummary: String, contextLinkURL: String) {
        let expandedPath = (workingDirectory as NSString).expandingTildeInPath
        let gitContext = resolveGitContext(workingDirectory: expandedPath)
        let reason = buildReasonSummary(
            explicitReason: "",
            llmPrompt: "",
            gitRepo: gitContext.repoLabel,
            gitBranch: gitContext.branch,
            gitCommit: gitContext.latestCommitSubject,
            commandSummary: commandSummary,
            blastRadius: blastRadius,
            workingDirectory: expandedPath
        )
        let link = !gitContext.remoteWebURL.isEmpty ? gitContext.remoteWebURL : existingContextLink
        return (reason.isEmpty ? existingReason : reason, link)
    }

    internal static func extractGitDashCPath(argv: [String]) -> String? {
        guard !argv.isEmpty, URL(fileURLWithPath: argv[0]).lastPathComponent == "git" else { return nil }
        var index = 1
        while index + 1 < argv.count {
            let token = argv[index]
            if token == "-C" {
                return argv[index + 1]
            }
            if token == "-c" || token == "--git-dir" || token == "--work-tree" {
                index += 2
                continue
            }
            if !token.hasPrefix("-") {
                break
            }
            index += 1
        }
        return nil
    }

    internal static func isHigherPriorityCommand(candidateName: String, currentBest: String) -> Bool {
        candidateName == "git"
            && (currentBest.hasPrefix("ssh-keygen")
                || currentBest.hasPrefix("ssh ")
                || currentBest.hasPrefix("enclave-ssh-queue"))
    }

    internal static func summarizeCommand(argv: [String], fallbackName: String) -> String {
        guard !argv.isEmpty else { return fallbackName }
        let baseName = URL(fileURLWithPath: argv[0]).lastPathComponent
        if baseName == "git" {
            return summarizeGitCommand(argv: argv)
        }
        if baseName == "ssh" || baseName == "ssh-keygen" || baseName == "enclave-ssh-queue" {
            let tailTokens = argv.dropFirst().prefix(5).map { token in
                token.count > 40 ? URL(fileURLWithPath: token).lastPathComponent : token
            }
            return ([baseName] + tailTokens).joined(separator: " ")
        }
        return ""
    }

    private static func summarizeGitCommand(argv: [String]) -> String {
        var cleaned: [String] = ["git"]
        var index = 1
        while index < argv.count && cleaned.count < 6 {
            let token = argv[index]
            if token == "-C" || token == "-c" || token == "--git-dir" || token == "--work-tree" {
                index += 2
                continue
            }
            if token == "-m" && index + 1 < argv.count {
                let message = argv[index + 1].replacingOccurrences(of: "\n", with: " ")
                let clipped = message.count > 72 ? String(message.prefix(72)) + "…" : message
                cleaned.append("-m \"\(clipped)\"")
                index += 2
                continue
            }
            cleaned.append(token)
            index += 1
        }
        return cleaned.joined(separator: " ")
    }

    private static func directClaudeSessionLogURL(
        projectsRoot: URL,
        workingDirectory: String,
        sessionID: String
    ) -> URL? {
        guard !workingDirectory.isEmpty else { return nil }
        let encodedDirectory = workingDirectory
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: "_", with: "-")
        let candidateURL = projectsRoot
            .appendingPathComponent(encodedDirectory, isDirectory: true)
            .appendingPathComponent("\(sessionID).jsonl")
        return FileManager.default.fileExists(atPath: candidateURL.path) ? candidateURL : nil
    }

    private static func parseBranchFromHeadFile(at headURL: URL) -> String {
        guard let headText = try? String(contentsOf: headURL, encoding: .utf8) else { return "" }
        let line = headText.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.hasPrefix("ref: refs/heads/") {
            return String(line.dropFirst("ref: refs/heads/".count))
        }
        return line.count >= 7 ? String(line.prefix(7)) : ""
    }

    private static func resolveGitConfigDirectory(gitDir: URL) -> URL {
        guard let commonRelative = try? String(contentsOf: gitDir.appendingPathComponent("commondir"), encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
            !commonRelative.isEmpty
        else { return gitDir }
        return gitDir.appendingPathComponent(commonRelative).standardizedFileURL
    }

    private static func locateGitDirectory(startingAt directory: URL) -> (repoRoot: URL, gitDir: URL)? {
        var current = directory.standardizedFileURL
        for _ in 0 ..< 12 {
            let dotGitURL = current.appendingPathComponent(".git")
            if let resolvedGitDir = resolveDotGitEntry(at: dotGitURL, parentDirectory: current) {
                return (current, resolvedGitDir)
            }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            current = parent
        }
        return nil
    }

    private static func resolveDotGitEntry(at dotGitURL: URL, parentDirectory: URL) -> URL? {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dotGitURL.path, isDirectory: &isDirectory) else {
            return nil
        }
        if isDirectory.boolValue {
            return dotGitURL
        }
        guard let text = try? String(contentsOf: dotGitURL, encoding: .utf8) else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("gitdir:") else { return nil }
        let rawPath = trimmed.dropFirst("gitdir:".count).trimmingCharacters(in: .whitespaces)
        return rawPath.hasPrefix("/")
            ? URL(fileURLWithPath: rawPath)
            : parentDirectory.appendingPathComponent(rawPath).standardizedFileURL
    }

    private static func parseOriginRemoteURL(gitConfigText: String) -> String {
        var isInOriginSection = false
        for rawLine in gitConfigText.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                isInOriginSection = (line == "[remote \"origin\"]")
                continue
            }
            if isInOriginSection, line.hasPrefix("url"), let equalsIndex = line.firstIndex(of: "=") {
                return String(line[line.index(after: equalsIndex)...]).trimmingCharacters(in: .whitespaces)
            }
        }
        return ""
    }

    private static func parseLatestCommitFromReflog(reflogURL: URL) -> String {
        guard FileManager.default.fileExists(atPath: reflogURL.path) else { return "" }
        let tailText = readTailUTF8(url: reflogURL, maxBytes: 8_192)
        for line in tailText.split(separator: "\n", omittingEmptySubsequences: true).reversed() {
            guard let tabIndex = line.firstIndex(of: "\t") else { continue }
            let message = String(line[line.index(after: tabIndex)...]).trimmingCharacters(in: .whitespaces)
            for prefix in ["commit (initial): ", "commit (amend): ", "commit: "] where message.hasPrefix(prefix) {
                return clipOneLine(String(message.dropFirst(prefix.count)), maxLength: 72)
            }
        }
        return ""
    }

    private static func readTailUTF8(url: URL, maxBytes: UInt64) -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? handle.close() }
        let fileSize = (try? handle.seekToEnd()) ?? 0
        let offset = fileSize > maxBytes ? (fileSize - maxBytes) : 0
        try? handle.seek(toOffset: offset)
        let data = handle.readDataToEndOfFile()
        return String(decoding: data, as: UTF8.self)
    }

    private static func isSafeSessionToken(_ token: String) -> Bool {
        !token.isEmpty
            && token.count <= 128
            && token.range(of: #"^[A-Za-z0-9._-]+$"#, options: .regularExpression) != nil
            && !token.contains("..")
    }

    private static func extractGitSubcommand(from tokens: [String]) -> String? {
        var index = 1
        while index < tokens.count {
            let token = tokens[index]
            if token == "-C" || token == "-c" || token == "--git-dir" || token == "--work-tree" {
                index += 2
                continue
            }
            if token.hasPrefix("-") {
                index += 1
                continue
            }
            return token.lowercased()
        }
        return nil
    }

    private static func extractInlineCommitMessage(from commandSummary: String) -> String? {
        guard let markerRange = commandSummary.range(of: #"-m ""#) else { return nil }
        let remainder = commandSummary[markerRange.upperBound...]
        guard let closingQuote = remainder.firstIndex(of: "\"") else { return nil }
        let extracted = String(remainder[..<closingQuote]).trimmingCharacters(in: .whitespacesAndNewlines)
        return extracted.isEmpty ? nil : extracted
    }

    private static func readRecentCommitEditMessage(at editMessageURL: URL) -> String {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: editMessageURL.path),
              let modifiedAt = attributes[.modificationDate] as? Date,
              abs(Date().timeIntervalSince(modifiedAt)) <= 300,
              let text = try? String(contentsOf: editMessageURL, encoding: .utf8)
        else { return "" }
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: true) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !trimmed.hasPrefix("#") {
                return clipOneLine(trimmed, maxLength: 72)
            }
        }
        return ""
    }

    private static func summarizeUnpushedCommitSubject(from blastRadius: BlastRadiusReport?) -> String? {
        guard let commits = blastRadius?.workSlice.commits, let latestCommit = commits.last else {
            return nil
        }
        let subject = latestCommit.subject.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !subject.isEmpty else { return nil }
        if commits.count > 1 {
            return "\(subject) 외 \(commits.count - 1)건"
        }
        return subject
    }

    private static func clipOneLine(_ text: String, maxLength: Int) -> String {
        let singleLine = text
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard singleLine.count > maxLength else { return singleLine }
        return String(singleLine.prefix(max(1, maxLength - 1))) + "…"
    }
}
