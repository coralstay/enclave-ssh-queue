// ---
// title: PeerProcessInspector
// description: macOS 피어 프로세스 조상 체인 검사 및 세션·터미널 컨텍스트 조립기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-24'
// ---
// [왜] 여러 터미널 창과 AI 세션이 동시에 서명을 요청할 때 아웃박스 카드에 호출 프로세스·명령·작업 폴더·
//   세션 ID·터미널 창 정보를 표시해 사용자가 승인 대상을 즉시 식별할 수 있게 해야 한다.
// [동작] LOCAL_PEERPID부터 최대 10단계 조상 프로세스를 순회해 PeerProcessInfo와 PeerSessionContext를 구성한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 실제 유닉스 소켓 검사·KERN_PROCARGS2 파서·세션 요약 테스트로 검증한다.
// [한계] Darwin 저수준 커널 조회와 iTerm2 AppleScript 조회는 PeerKernelProbes 확장이 담당한다.

import Darwin
import Foundation

public enum PeerProcessInspector {
    internal static let solLocal: Int32 = 0
    internal static let localPeerPID: Int32 = 0x002
    internal static let maxPathSize = 4096
    private static let maxAncestorDepth = 10

    private struct AncestorProcessSnapshot {
        var mergedEnv: [String: String] = [:]
        var bestCommand: String = ""
        var bestCWD: String = ""
        var gitDashCPath: String = ""
        var bestTTY: String = ""
        var ancestorNames: [String] = []
    }

    public static func inspect(socketFD: Int32) -> PeerProcessInfo {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        let rc = getsockopt(socketFD, solLocal, localPeerPID, &pid, &length)
        guard rc == 0, pid > 0 else {
            return PeerProcessInfo(
                pid: -1,
                executableName: "unknown",
                executablePath: "",
                parentSummary: ""
            )
        }
        return inspect(pid: pid)
    }

    public static func inspect(pid: pid_t) -> PeerProcessInfo {
        let execPath = executablePath(for: pid)
        let execName = execPath.isEmpty
            ? "pid-\(pid)"
            : URL(fileURLWithPath: execPath).lastPathComponent

        let parentSummary = resolveParentSummary(for: pid)
        let context = extractSessionContext(startingAt: pid)
        return PeerProcessInfo(
            pid: pid,
            executableName: execName,
            executablePath: execPath,
            parentSummary: parentSummary,
            sessionContext: context
        )
    }

    /// Formats an iTerm2 `w0t1p0:UUID` session string into a readable window coordinate and UUID.
    public static func parseITermSessionID(_ raw: String) -> (windowCoord: String?, uuid: String?) {
        let parts = raw.split(separator: ":", maxSplits: 1).map(String.init)
        guard !parts.isEmpty else { return (nil, nil) }
        let prefix = parts[0]
        let uuid = parts.count > 1 ? parts[1] : nil
        let pattern = #"^w(\d+)t(\d+)p(\d+)$"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: prefix, range: NSRange(prefix.startIndex..., in: prefix)),
              let windowRange = Range(match.range(at: 1), in: prefix),
              let tabRange = Range(match.range(at: 2), in: prefix),
              let paneRange = Range(match.range(at: 3), in: prefix)
        else {
            return (nil, uuid)
        }
        let windowNumber = Int(prefix[windowRange]).map { $0 + 1 } ?? 1
        let tabNumber = Int(prefix[tabRange]).map { $0 + 1 } ?? 1
        let paneNumber = Int(prefix[paneRange]).map { $0 + 1 } ?? 1
        let paneSuffix = paneNumber > 1 ? " · 분할 #\(paneNumber)" : ""
        return ("창 #\(windowNumber) · 탭 #\(tabNumber)\(paneSuffix)", uuid)
    }

    private static func resolveParentSummary(for pid: pid_t) -> String {
        guard let parentPID = bsdInfo(of: pid)?.ppid, parentPID > 1 else { return "" }
        let parentPath = executablePath(for: parentPID)
        guard !parentPath.isEmpty else { return "PID \(parentPID)" }
        let parentName = URL(fileURLWithPath: parentPath).lastPathComponent
        return "\(parentName) (PID \(parentPID))"
    }

    private static func extractSessionContext(startingAt startPID: pid_t) -> PeerSessionContext {
        let ancestorSnapshot = collectAncestorProcessSnapshot(startingAt: startPID)
        let mergedEnv = ancestorSnapshot.mergedEnv
        let effectiveRepoCWD = resolveEffectiveRepositoryDirectory(
            gitDashCPath: ancestorSnapshot.gitDashCPath,
            workingDirectory: ancestorSnapshot.bestCWD.isEmpty ? (mergedEnv["PWD"] ?? "") : ancestorSnapshot.bestCWD
        )
        let shortCWD = shortenHomePath(effectiveRepoCWD)
        let callerKind = detectCallerKind(env: mergedEnv, ancestorNames: ancestorSnapshot.ancestorNames)

        let itermRaw = mergedEnv["ITERM_SESSION_ID"] ?? mergedEnv["TERM_SESSION_ID"] ?? ""
        let (itermCoord, itermUUID) = parseITermSessionID(itermRaw)
        let agyConversationID = mergedEnv["ANTIGRAVITY_CONVERSATION_ID"] ?? ""
        let claudeSessionID = mergedEnv["CLAUDE_SESSION_ID"] ?? ""

        let sessionID = resolveSessionIdentifier(
            agyConversationID: agyConversationID,
            claudeSessionID: claudeSessionID,
            itermRaw: itermRaw,
            itermUUID: itermUUID,
            tmuxPane: mergedEnv["TMUX_PANE"] ?? "",
            ttyName: ancestorSnapshot.bestTTY,
            startPID: startPID
        )
        let terminalWindow = buildTerminalWindowLabel(
            env: mergedEnv,
            itermRaw: itermRaw,
            itermCoord: itermCoord,
            ancestorNames: ancestorSnapshot.ancestorNames,
            ttyName: ancestorSnapshot.bestTTY
        )

        let gitContext = resolveGitContext(workingDirectory: effectiveRepoCWD)
        let sessionLinkURL = resolveSessionTranscriptLink(
            agyConversationID: agyConversationID,
            claudeSessionID: claudeSessionID,
            workingDirectory: effectiveRepoCWD
        )
        let explicitLink = sanitizeLinkURL(mergedEnv["ENCLAVE_SSH_QUEUE_LINK"] ?? "")
        let reasonSummary = buildReasonSummary(
            explicitReason: "",
            llmPrompt: "",
            gitRepo: gitContext.repoLabel,
            gitBranch: gitContext.branch,
            gitCommit: gitContext.latestCommitSubject,
            commandSummary: ancestorSnapshot.bestCommand,
            workingDirectory: effectiveRepoCWD
        )
        let contextLinkURL = !explicitLink.isEmpty
            ? explicitLink
            : (!gitContext.remoteWebURL.isEmpty ? gitContext.remoteWebURL : sessionLinkURL)

        return PeerSessionContext(
            callerKind: callerKind,
            sessionID: sessionID,
            terminalWindow: terminalWindow,
            workingDirectory: shortCWD,
            gitBranch: gitContext.branch,
            commandSummary: ancestorSnapshot.bestCommand,
            itermSessionUUID: itermUUID,
            ttyName: ancestorSnapshot.bestTTY,
            reasonSummary: reasonSummary,
            contextLinkURL: contextLinkURL,
            sessionLinkURL: sessionLinkURL
        )
    }

    private static func collectAncestorProcessSnapshot(startingAt startPID: pid_t) -> AncestorProcessSnapshot {
        var snapshot = AncestorProcessSnapshot()
        var currentPID = startPID
        var visitedPIDs: Set<pid_t> = []

        for _ in 0 ..< maxAncestorDepth {
            guard currentPID > 1, !visitedPIDs.contains(currentPID) else { break }
            visitedPIDs.insert(currentPID)

            let info = bsdInfo(of: currentPID)
            if snapshot.bestTTY.isEmpty, let tty = info?.ttyName, !tty.isEmpty {
                snapshot.bestTTY = tty
            }

            let execPath = executablePath(for: currentPID)
            let execName = execPath.isEmpty ? "" : URL(fileURLWithPath: execPath).lastPathComponent
            if !execName.isEmpty {
                snapshot.ancestorNames.append(execName)
            }
            if snapshot.bestCWD.isEmpty, let cwd = currentWorkingDirectory(of: currentPID), !cwd.isEmpty {
                snapshot.bestCWD = cwd
            }
            mergeProcArgsSnapshot(pid: currentPID, executableName: execName, into: &snapshot)

            guard let parentPID = info?.ppid, parentPID > 1 else { break }
            currentPID = parentPID
        }
        return snapshot
    }

    private static func mergeProcArgsSnapshot(
        pid: pid_t,
        executableName: String,
        into snapshot: inout AncestorProcessSnapshot
    ) {
        guard let rawArgs = readProcArgs2(pid: pid) else { return }
        let (argv, env) = parseProcArgs2(rawArgs)
        for (key, value) in env where snapshot.mergedEnv[key] == nil {
            snapshot.mergedEnv[key] = value
        }
        if snapshot.gitDashCPath.isEmpty, let extractedRepo = extractGitDashCPath(argv: argv) {
            snapshot.gitDashCPath = extractedRepo
        }
        if snapshot.bestCommand.isEmpty
            || isHigherPriorityCommand(candidateName: executableName, currentBest: snapshot.bestCommand)
        {
            let summarized = summarizeCommand(argv: argv, fallbackName: executableName)
            if !summarized.isEmpty {
                snapshot.bestCommand = summarized
            }
        }
    }

    private static func resolveEffectiveRepositoryDirectory(gitDashCPath: String, workingDirectory: String) -> String {
        guard !gitDashCPath.isEmpty else { return workingDirectory }
        if gitDashCPath.hasPrefix("/") {
            return gitDashCPath
        }
        guard !workingDirectory.isEmpty else { return gitDashCPath }
        return URL(fileURLWithPath: workingDirectory)
            .appendingPathComponent(gitDashCPath)
            .standardizedFileURL.path
    }

    private static func detectCallerKind(env: [String: String], ancestorNames: [String]) -> String {
        if let aiAgent = env["AI_AGENT"], !aiAgent.isEmpty {
            return aiAgent == "antigravity_agy" ? "Antigravity" : aiAgent
        }
        if env["ANTIGRAVITY_CONVERSATION_ID"] != nil || ancestorNames.contains("agy") {
            return "Antigravity"
        }
        if env["CLAUDE_SESSION_ID"] != nil || env["CLAUDECODE"] != nil || ancestorNames.contains("claude") {
            return "Claude Code"
        }
        return "사람 터미널"
    }

    private static func resolveSessionIdentifier(
        agyConversationID: String,
        claudeSessionID: String,
        itermRaw: String,
        itermUUID: String?,
        tmuxPane: String,
        ttyName: String,
        startPID: pid_t
    ) -> String {
        if !agyConversationID.isEmpty { return "agy:\(agyConversationID.prefix(8))" }
        if !claudeSessionID.isEmpty { return "claude:\(claudeSessionID.prefix(8))" }
        if let itermUUID, !itermUUID.isEmpty {
            let prefix = itermRaw.split(separator: ":").first.map(String.init) ?? "iterm"
            return "\(prefix):\(itermUUID.prefix(8))"
        }
        if !tmuxPane.isEmpty { return "tmux:\(tmuxPane)" }
        if !ttyName.isEmpty { return "tty:\(ttyName)" }
        return "pid:\(startPID)"
    }

    private static func buildTerminalWindowLabel(
        env: [String: String],
        itermRaw: String,
        itermCoord: String?,
        ancestorNames: [String],
        ttyName: String
    ) -> String {
        let termProgram = env["TERM_PROGRAM"] ?? ""
        let profile = env["ITERM_PROFILE"] ?? ""
        let customTitle = env["ENCLAVE_TERM_TITLE"] ?? env["TERM_WINDOW_TITLE"] ?? ""

        var parts: [String] = []
        if termProgram == "iTerm.app" || !itermRaw.isEmpty {
            parts.append("iTerm2")
            if let itermCoord { parts.append(itermCoord) }
        } else if !termProgram.isEmpty {
            parts.append(termProgram)
        } else if let knownApp = ancestorNames.first(where: {
            ["iTerm2", "Terminal", "Ghostty", "WezTerm", "Code", "Cursor"].contains($0)
        }) {
            parts.append(knownApp)
        } else {
            parts.append("터미널")
        }
        if !customTitle.isEmpty {
            parts.append("\"\(customTitle)\"")
        } else if !profile.isEmpty {
            parts.append("[\(profile)]")
        }
        if !ttyName.isEmpty {
            parts.append("(\(ttyName))")
        }
        return parts.joined(separator: " ")
    }

    private static func resolveSessionTranscriptLink(
        agyConversationID: String,
        claudeSessionID: String,
        workingDirectory: String
    ) -> String {
        let homeURL = FileManager.default.homeDirectoryForCurrentUser
        if !agyConversationID.isEmpty {
            return resolveAntigravitySessionContext(conversationID: agyConversationID, homeDirectory: homeURL).transcriptURL
        }
        if !claudeSessionID.isEmpty {
            return resolveClaudeSessionContext(
                sessionID: claudeSessionID,
                workingDirectory: workingDirectory,
                homeDirectory: homeURL
            ).transcriptURL
        }
        return ""
    }
}
