// ---
// title: PeerKernelProbes
// description: Darwin 커널 프로세스 조회(KERN_PROCARGS2·libproc) 및 iTerm2 AppleScript 창 제목 조회 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] macOS Darwin sysctl/libproc 시스템 호출과 iTerm2 osascript 조회를
//   상위 세션 조립 로직(PeerProcessInspector)에서 분리해 400줄 이하로 유지한다.
// [동작] KERN_PROCARGS2 버퍼 파싱, 실행 경로·작업 디렉토리·TTY 조회, 제한 시간 iTerm2 창 제목 조회를 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 KERN_PROCARGS2 파서 및 소켓 피어 검사 테스트로 검증한다.
// [한계] 타 사용자 프로세스나 샌드박스 격리 프로세스의 KERN_PROCARGS2·자동화가 거부되면 nil 또는 빈 문자열을 반환한다.

import Darwin
import Foundation

extension PeerProcessInspector {
    /// Parses raw macOS `KERN_PROCARGS2` buffer into (argv, envDict). Pure function for deterministic unit tests.
    public static func parseProcArgs2(_ raw: Data) -> (argv: [String], env: [String: String]) {
        guard raw.count >= 4 else { return ([], [:]) }
        let argc = raw.withUnsafeBytes { buffer -> Int in
            Int(buffer.loadUnaligned(as: Int32.self))
        }
        guard argc >= 0, argc <= 4096 else { return ([], [:]) }

        let bytes = Array(raw)
        var cursor = 4
        while cursor < bytes.count, bytes[cursor] != 0 { cursor += 1 }
        while cursor < bytes.count, bytes[cursor] == 0 { cursor += 1 }

        var argv: [String] = []
        argv.reserveCapacity(min(argc, 64))
        for _ in 0 ..< argc {
            guard cursor < bytes.count else { break }
            let start = cursor
            while cursor < bytes.count, bytes[cursor] != 0 { cursor += 1 }
            argv.append(String(decoding: bytes[start ..< cursor], as: UTF8.self))
            if cursor < bytes.count { cursor += 1 }
        }

        var env: [String: String] = [:]
        while cursor < bytes.count {
            if bytes[cursor] == 0 {
                cursor += 1
                continue
            }
            let start = cursor
            while cursor < bytes.count, bytes[cursor] != 0 { cursor += 1 }
            let entry = String(decoding: bytes[start ..< cursor], as: UTF8.self)
            if let equalsIndex = entry.firstIndex(of: "=") {
                let key = String(entry[..<equalsIndex])
                let value = String(entry[entry.index(after: equalsIndex)...])
                if !key.isEmpty {
                    env[key] = value
                }
            }
            if cursor < bytes.count { cursor += 1 }
        }

        return (argv, env)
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

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]
        let outputPipe = Pipe()
        process.standardOutput = outputPipe
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            ITermTitleCircuitBreaker.shared.recordFailure()
            return nil
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while process.isRunning && Date() < deadline {
            usleep(10_000)
        }
        if process.isRunning {
            process.terminate()
            ITermTitleCircuitBreaker.shared.recordFailure()
            return nil
        }

        guard process.terminationStatus == 0 else {
            ITermTitleCircuitBreaker.shared.recordFailure()
            return nil
        }

        let output = String(decoding: outputPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !output.isEmpty else { return nil }
        ITermTitleCircuitBreaker.shared.recordSuccess()
        return formatITermWindowTitle(output)
    }

    internal static func shortenHomePath(_ path: String) -> String {
        guard !path.isEmpty else { return "" }
        let homeDirectory = NSHomeDirectory()
        if path == homeDirectory { return "~" }
        if path.hasPrefix(homeDirectory + "/") {
            return "~" + path.dropFirst(homeDirectory.count)
        }
        return path
    }

    internal static func executablePath(for pid: pid_t) -> String {
        var buffer = [CChar](repeating: 0, count: maxPathSize)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return "" }
        let validBytes = buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }
        return String(decoding: validBytes, as: UTF8.self)
    }

    internal static func currentWorkingDirectory(of pid: pid_t) -> String? {
        var vnodeInfo = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vnodeInfo, size) == size else { return nil }
        return withUnsafePointer(to: vnodeInfo.pvi_cdir.vip_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cString in
                String(cString: cString)
            }
        }
    }

    internal static func bsdInfo(of pid: pid_t) -> (ppid: pid_t, ttyName: String)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        let ttyDevice = dev_t(bitPattern: info.e_tdev)
        var ttyName = ""
        if ttyDevice != 0 && ttyDevice != -1, let cName = devname(ttyDevice, S_IFCHR) {
            let decoded = String(cString: cName)
            if decoded != "??" { ttyName = decoded }
        }
        return (pid_t(info.pbi_ppid), ttyName)
    }

    internal static func readProcArgs2(pid: pid_t) -> Data? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        let cappedSize = min(size, 256 * 1024)
        var buffer = Data(count: cappedSize)
        var actualSize = cappedSize
        let rc = buffer.withUnsafeMutableBytes { rawBuffer in
            sysctl(&mib, 3, rawBuffer.baseAddress, &actualSize, nil, 0)
        }
        guard rc == 0, actualSize > 4 else { return nil }
        buffer.count = actualSize
        return buffer
    }

    private static func formatITermWindowTitle(_ rawOutput: String) -> String? {
        let pieces = rawOutput.components(separatedBy: " ||| ")
        let windowTitle = pieces.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let sessionTitle = pieces.count > 1 ? pieces[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
        if !windowTitle.isEmpty && !sessionTitle.isEmpty && windowTitle != sessionTitle {
            return "\(windowTitle) / \(sessionTitle)"
        }
        if !windowTitle.isEmpty { return windowTitle }
        return sessionTitle.isEmpty ? nil : sessionTitle
    }
}
