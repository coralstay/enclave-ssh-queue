// ---
// title: PeerProcessInspector
// description: macOS 커널 프로세스 검사기 (요청 개요·명령·작업 폴더·세션 ID·iTerm2 터미널 창 이름 추출)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-17'
// ---
// [왜] 여러 터미널 창과 AI 세션이 동시에 서명을 요청할 때 아웃박스 카드에 요청 개요(무슨 명령·어느 저장소),
//   세션 ID, 터미널 창 이름을 함께 보여 주어야 사용자가 안심하고 클릭 승인·거절을 결정할 수 있다.
// [동작] LOCAL_PEERPID부터 조상 프로세스 체인을 따라 KERN_PROCARGS2·PROC_PIDVNODEPATHINFO·PROC_PIDTBSDINFO를 읽어
//   명령·작업 디렉터리·세션 ID·창 좌표를 즉시 추출하고, iTerm2 세션 UUID로 실시간 창 제목을 비동기 보강한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 실제 유닉스 소켓 검사·KERN_PROCARGS2 파서·세션 요약 테스트로 검증한다.
// [한계] 타 사용자 프로세스나 샌드박스 격리 프로세스의 KERN_PROCARGS2·iTerm2 자동화가 거부되면 안전한 기본값으로 폴백한다.

import Darwin
import Foundation

public struct PeerSessionContext: Equatable, Sendable {
    public let callerKind: String
    public let sessionID: String
    public let terminalWindow: String
    public let workingDirectory: String
    public let commandSummary: String
    public let itermSessionUUID: String?
    public let ttyName: String

    public init(
        callerKind: String = "로컬 프로세스",
        sessionID: String = "",
        terminalWindow: String = "",
        workingDirectory: String = "",
        commandSummary: String = "",
        itermSessionUUID: String? = nil,
        ttyName: String = ""
    ) {
        self.callerKind = callerKind
        self.sessionID = sessionID
        self.terminalWindow = terminalWindow
        self.workingDirectory = workingDirectory
        self.commandSummary = commandSummary
        self.itermSessionUUID = itermSessionUUID
        self.ttyName = ttyName
    }
}

public enum PeerProcessInspector {
    private static let solLocal: Int32 = 0
    private static let localPeerPID: Int32 = 0x002
    private static let maxPathSize = 4096
    private static let maxAncestorDepth = 10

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

        var parentSummary = ""
        if let ppid = bsdInfo(of: pid)?.ppid, ppid > 1 {
            let parentPath = executablePath(for: ppid)
            if !parentPath.isEmpty {
                let parentName = URL(fileURLWithPath: parentPath).lastPathComponent
                parentSummary = "\(parentName) (PID \(ppid))"
            } else {
                parentSummary = "PID \(ppid)"
            }
        }

        let context = extractSessionContext(startingAt: pid)
        return PeerProcessInfo(
            pid: pid,
            executableName: execName,
            executablePath: execPath,
            parentSummary: parentSummary,
            sessionContext: context
        )
    }

    /// Parses raw macOS `KERN_PROCARGS2` buffer into (argv, envDict). Pure function for deterministic unit tests.
    public static func parseProcArgs2(_ raw: Data) -> (argv: [String], env: [String: String]) {
        guard raw.count >= 4 else { return ([], [:]) }
        let argc = raw.withUnsafeBytes { buf -> Int in
            Int(buf.loadUnaligned(as: Int32.self))
        }
        guard argc >= 0, argc <= 4096 else { return ([], [:]) }

        let bytes = Array(raw)
        var idx = 4
        // 1) Skip exec_path C-string
        while idx < bytes.count, bytes[idx] != 0 { idx += 1 }
        // 2) Skip trailing NUL padding after exec_path
        while idx < bytes.count, bytes[idx] == 0 { idx += 1 }

        // 3) Read argc argv strings
        var argv: [String] = []
        argv.reserveCapacity(min(argc, 64))
        for _ in 0 ..< argc {
            guard idx < bytes.count else { break }
            let start = idx
            while idx < bytes.count, bytes[idx] != 0 { idx += 1 }
            let str = String(decoding: bytes[start ..< idx], as: UTF8.self)
            argv.append(str)
            if idx < bytes.count { idx += 1 }
        }

        // 4) Read environment KEY=VALUE strings until empty or buffer end
        var env: [String: String] = [:]
        while idx < bytes.count {
            if bytes[idx] == 0 {
                idx += 1
                continue
            }
            let start = idx
            while idx < bytes.count, bytes[idx] != 0 { idx += 1 }
            let entry = String(decoding: bytes[start ..< idx], as: UTF8.self)
            if let eq = entry.firstIndex(of: "=") {
                let key = String(entry[..<eq])
                let val = String(entry[entry.index(after: eq)...])
                if !key.isEmpty {
                    env[key] = val
                }
            }
            if idx < bytes.count { idx += 1 }
        }

        return (argv, env)
    }

    /// Formats an iTerm2 `w0t1p0:UUID` session string into a readable window coordinate and UUID.
    public static func parseITermSessionID(_ raw: String) -> (windowCoord: String?, uuid: String?) {
        let parts = raw.split(separator: ":", maxSplits: 1).map(String.init)
        guard !parts.isEmpty else { return (nil, nil) }
        let prefix = parts[0]
        let uuid = parts.count > 1 ? parts[1] : nil
        // Match w<win>t<tab>p<pane>
        let pattern = #"^w(\d+)t(\d+)p(\d+)$"#
        if let regex = try? NSRegularExpression(pattern: pattern),
           let match = regex.firstMatch(in: prefix, range: NSRange(prefix.startIndex..., in: prefix)),
           let wRange = Range(match.range(at: 1), in: prefix),
           let tRange = Range(match.range(at: 2), in: prefix),
           let pRange = Range(match.range(at: 3), in: prefix)
        {
            let w = Int(prefix[wRange]).map { $0 + 1 } ?? 1
            let t = Int(prefix[tRange]).map { $0 + 1 } ?? 1
            let p = Int(prefix[pRange]).map { $0 + 1 } ?? 1
            let panePart = p > 1 ? " · 분할 #\(p)" : ""
            return ("창 #\(w) · 탭 #\(t)\(panePart)", uuid)
        }
        return (nil, uuid)
    }

    /// Best-effort bounded-timeout lookup of live iTerm2 window & tab title via AppleScript.
    /// Returns nil silently if iTerm2 automation permission is denied or times out.
    public static func resolveITerm2WindowTitle(sessionUUID: String, timeoutSeconds: TimeInterval = 0.35) -> String? {
        guard !sessionUUID.isEmpty,
              sessionUUID.range(of: #"^[A-Za-z0-9-]+$"#, options: .regularExpression) != nil
        else { return nil }
        guard !ITermTitleCircuitBreaker.shared.isTripped else { return nil }

        let script = """
        tell application id "com.googlecode.iterm2"
            repeat with w in windows
                set wName to name of w
                repeat with t in tabs of w
                    repeat with s in sessions of t
                        if (unique ID of s as text) is "\(sessionUUID)" then
                            set sName to name of s
                            return wName & " ||| " & sName
                        end if
                    end repeat
                end repeat
            end repeat
        end tell
        return ""
        """

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            ITermTitleCircuitBreaker.shared.recordFailure()
            return nil
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while proc.isRunning && Date() < deadline {
            usleep(10_000)
        }
        if proc.isRunning {
            proc.terminate()
            ITermTitleCircuitBreaker.shared.recordFailure()
            return nil
        }

        guard proc.terminationStatus == 0 else {
            // Permission denied (-1743) or app unavailable: trip circuit breaker briefly so we never stall or spam prompts.
            ITermTitleCircuitBreaker.shared.recordFailure()
            return nil
        }

        let out = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !out.isEmpty else { return nil }
        ITermTitleCircuitBreaker.shared.recordSuccess()

        let pieces = out.components(separatedBy: " ||| ")
        let winTitle = pieces.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let sessTitle = pieces.count > 1 ? pieces[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
        if !winTitle.isEmpty && !sessTitle.isEmpty && winTitle != sessTitle {
            return "\(winTitle) / \(sessTitle)"
        }
        return !winTitle.isEmpty ? winTitle : (!sessTitle.isEmpty ? sessTitle : nil)
    }

    private static func extractSessionContext(startingAt startPID: pid_t) -> PeerSessionContext {
        var mergedEnv: [String: String] = [:]
        var bestCommand = ""
        var bestCWD = ""
        var bestTTY = ""
        var ancestorNames: [String] = []

        var currentPID = startPID
        var visited: Set<pid_t> = []

        for _ in 0 ..< maxAncestorDepth {
            guard currentPID > 1, !visited.contains(currentPID) else { break }
            visited.insert(currentPID)

            let info = bsdInfo(of: currentPID)
            if bestTTY.isEmpty, let tty = info?.ttyName, !tty.isEmpty {
                bestTTY = tty
            }

            let path = executablePath(for: currentPID)
            let name = path.isEmpty ? "" : URL(fileURLWithPath: path).lastPathComponent
            if !name.isEmpty {
                ancestorNames.append(name)
            }

            if bestCWD.isEmpty, let cwd = currentWorkingDirectory(of: currentPID), !cwd.isEmpty {
                bestCWD = cwd
            }

            if let raw = readProcArgs2(pid: currentPID) {
                let (argv, env) = parseProcArgs2(raw)
                // Keep closest process's env values first, fill missing keys from parents.
                for (k, v) in env where mergedEnv[k] == nil {
                    mergedEnv[k] = v
                }
                if bestCommand.isEmpty || isHigherPriorityCommand(candidateName: name, currentBest: bestCommand) {
                    let summarized = summarizeCommand(argv: argv, fallbackName: name)
                    if !summarized.isEmpty {
                        bestCommand = summarized
                    }
                }
            }

            guard let ppid = info?.ppid, ppid > 1 else { break }
            currentPID = ppid
        }

        if bestCWD.isEmpty, let pwd = mergedEnv["PWD"] {
            bestCWD = pwd
        }
        let shortCWD = shortenHomePath(bestCWD)

        // Identify caller kind (Antigravity / Claude Code / Human terminal)
        let callerKind: String
        if let aiAgent = mergedEnv["AI_AGENT"], !aiAgent.isEmpty {
            callerKind = aiAgent == "antigravity_agy" ? "Antigravity" : aiAgent
        } else if mergedEnv["ANTIGRAVITY_CONVERSATION_ID"] != nil || ancestorNames.contains("agy") {
            callerKind = "Antigravity"
        } else if mergedEnv["CLAUDE_SESSION_ID"] != nil || mergedEnv["CLAUDECODE"] != nil || ancestorNames.contains("claude") {
            callerKind = "Claude Code"
        } else {
            callerKind = "사람 터미널"
        }

        // Session ID priority: AI conversation/session ID -> iTerm session -> Term session -> tmux -> TTY -> PID
        let itermRaw = mergedEnv["ITERM_SESSION_ID"] ?? mergedEnv["TERM_SESSION_ID"] ?? ""
        let (itermCoord, itermUUID) = parseITermSessionID(itermRaw)

        let sessionID: String
        if let agyID = mergedEnv["ANTIGRAVITY_CONVERSATION_ID"], !agyID.isEmpty {
            sessionID = "agy:\(agyID.prefix(8))"
        } else if let claudeID = mergedEnv["CLAUDE_SESSION_ID"], !claudeID.isEmpty {
            sessionID = "claude:\(claudeID.prefix(8))"
        } else if let itermUUID, !itermUUID.isEmpty {
            let prefix = itermRaw.split(separator: ":").first.map(String.init) ?? "iterm"
            sessionID = "\(prefix):\(itermUUID.prefix(8))"
        } else if let tmuxPane = mergedEnv["TMUX_PANE"], !tmuxPane.isEmpty {
            sessionID = "tmux:\(tmuxPane)"
        } else if !bestTTY.isEmpty {
            sessionID = "tty:\(bestTTY)"
        } else {
            sessionID = "pid:\(startPID)"
        }

        // Terminal window label (immediate kernel-backed baseline; iTerm2 live title enriched asynchronously)
        let termProgram = mergedEnv["TERM_PROGRAM"] ?? ""
        let profile = mergedEnv["ITERM_PROFILE"] ?? ""
        let customTitle = mergedEnv["ENCLAVE_TERM_TITLE"] ?? mergedEnv["TERM_WINDOW_TITLE"] ?? ""

        var termParts: [String] = []
        if termProgram == "iTerm.app" || !itermRaw.isEmpty {
            termParts.append("iTerm2")
            if let itermCoord { termParts.append(itermCoord) }
        } else if !termProgram.isEmpty {
            termParts.append(termProgram)
        } else if let termApp = ancestorNames.first(where: { ["iTerm2", "Terminal", "Ghostty", "WezTerm", "Code", "Cursor"].contains($0) }) {
            termParts.append(termApp)
        } else {
            termParts.append("터미널")
        }
        if !customTitle.isEmpty {
            termParts.append("\"\(customTitle)\"")
        } else if !profile.isEmpty {
            termParts.append("[\(profile)]")
        }
        if !bestTTY.isEmpty {
            termParts.append("(\(bestTTY))")
        }
        let terminalWindow = termParts.joined(separator: " ")

        return PeerSessionContext(
            callerKind: callerKind,
            sessionID: sessionID,
            terminalWindow: terminalWindow,
            workingDirectory: shortCWD,
            commandSummary: bestCommand,
            itermSessionUUID: itermUUID,
            ttyName: bestTTY
        )
    }

    private static func isHigherPriorityCommand(candidateName: String, currentBest: String) -> Bool {
        // Prefer `git ...` over low-level `ssh-keygen` / `ssh` child command for human-readable overview.
        if candidateName == "git" && (currentBest.hasPrefix("ssh-keygen") || currentBest.hasPrefix("ssh ")) {
            return true
        }
        return false
    }

    private static func summarizeCommand(argv: [String], fallbackName: String) -> String {
        guard !argv.isEmpty else { return fallbackName }
        let base = URL(fileURLWithPath: argv[0]).lastPathComponent
        if base == "git" {
            // Skip `-C <path>` and `-c key=val` pairs to highlight the actual git subcommand.
            var cleaned: [String] = ["git"]
            var i = 1
            while i < argv.count && cleaned.count < 6 {
                let tok = argv[i]
                if tok == "-C" || tok == "-c" || tok == "--git-dir" || tok == "--work-tree" {
                    i += 2
                    continue
                }
                if tok == "-m" && i + 1 < argv.count {
                    let msg = argv[i + 1].replacingOccurrences(of: "\n", with: " ")
                    let clipped = msg.count > 44 ? String(msg.prefix(44)) + "…" : msg
                    cleaned.append("-m \"\(clipped)\"")
                    i += 2
                    continue
                }
                cleaned.append(tok)
                i += 1
            }
            return cleaned.joined(separator: " ")
        }
        if base == "ssh" || base == "ssh-keygen" {
            let tail = argv.dropFirst().prefix(5).map { tok in
                tok.count > 40 ? URL(fileURLWithPath: tok).lastPathComponent : tok
            }
            return ([base] + tail).joined(separator: " ")
        }
        return ""
    }

    private static func shortenHomePath(_ path: String) -> String {
        guard !path.isEmpty else { return "" }
        let home = NSHomeDirectory()
        if path == home { return "~" }
        if path.hasPrefix(home + "/") {
            return "~" + path.dropFirst(home.count)
        }
        return path
    }

    private static func executablePath(for pid: pid_t) -> String {
        var buffer = [CChar](repeating: 0, count: maxPathSize)
        let result = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard result > 0 else { return "" }
        let validBytes = buffer.prefix(Int(result)).map { UInt8(bitPattern: $0) }
        return String(decoding: validBytes, as: UTF8.self)
    }

    private static func currentWorkingDirectory(of pid: pid_t) -> String? {
        var vinfo = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        let rc = proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vinfo, size)
        guard rc == size else { return nil }
        return withUnsafePointer(to: vinfo.pvi_cdir.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cstr in
                String(cString: cstr)
            }
        }
    }

    private static func bsdInfo(of pid: pid_t) -> (ppid: pid_t, ttyName: String)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let result = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard result == size else { return nil }
        let tdev = dev_t(bitPattern: info.e_tdev)
        var ttyName = ""
        if tdev != 0 && tdev != -1 {
            if let cname = devname(tdev, S_IFCHR) {
                let s = String(cString: cname)
                if s != "??" { ttyName = s }
            }
        }
        return (pid_t(info.pbi_ppid), ttyName)
    }

    private static func readProcArgs2(pid: pid_t) -> Data? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        // Cap allocation to 256 KiB to avoid pathological environment sizes.
        let capped = min(size, 256 * 1024)
        var buffer = Data(count: capped)
        var actualSize = capped
        let rc = buffer.withUnsafeMutableBytes { raw in
            sysctl(&mib, 3, raw.baseAddress, &actualSize, nil, 0)
        }
        guard rc == 0, actualSize > 4 else { return nil }
        buffer.count = actualSize
        return buffer
    }
}

private final class ITermTitleCircuitBreaker: @unchecked Sendable {
    static let shared = ITermTitleCircuitBreaker()
    private let lock = NSLock()
    private var consecutiveFailures = 0
    private var openUntil: Date = .distantPast

    var isTripped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return Date() < openUntil
    }

    func recordFailure() {
        lock.lock()
        consecutiveFailures += 1
        if consecutiveFailures >= 2 {
            // Back off for 5 minutes if Automation permission is denied or iTerm2 is busy.
            openUntil = Date().addingTimeInterval(300)
        }
        lock.unlock()
    }

    func recordSuccess() {
        lock.lock()
        consecutiveFailures = 0
        openUntil = .distantPast
        lock.unlock()
    }
}
