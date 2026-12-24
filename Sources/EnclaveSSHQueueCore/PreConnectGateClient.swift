// ---
// title: PreConnectGateClient
// description: core.sshCommand 진입용 연결 전 게이트 클라이언트(ssh-gate) 및 /usr/bin/ssh execv 교체기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] PreConnectGateClient의 SSH 인자 파싱·게이트 소켓 요청·execv 프로세스 교체 로직을
//   서버 코드에서 분리해 클라이언트-서버 경계와 단일 사용 PID 핸드오프를 명확히 유지한다.
// [동작] 비네트워크 ssh 프로브(-V/-G/-O)를 우회하고 gate.sock 승인 직후 동일 PID로 /usr/bin/ssh를 execv한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift의 인자 파싱·게이트 종단간 테스트로 검증한다.
// [한계] gate.sock이 비활성 상태이면 nil을 반환해 표준 /usr/bin/ssh 경로로 안전하게 폴백한다.

import Darwin
import Foundation

public enum PreConnectGateClient {
    private static let optionsWithArgument: Set<String> = [
        "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
        "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q",
        "-R", "-S", "-W", "-w",
    ]

    /// Returns true when ssh is being invoked for non-network version/config/control probes (e.g. `ssh -V`, `ssh -G`, `ssh -O`).
    public static func shouldBypassGate(
        sshArgs: [String],
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Bool {
        if environment["ENCLAVE_SSH_QUEUE_BYPASS_GATE"] == "1" {
            return true
        }
        guard !sshArgs.isEmpty else { return true }
        var index = 0
        while index < sshArgs.count {
            let arg = sshArgs[index]
            if arg == "--" { break }
            if arg == "-V" || arg == "-G" || arg == "-O" {
                return true
            }
            if optionsWithArgument.contains(arg) {
                index += 2
                continue
            }
            if !arg.hasPrefix("-") {
                break
            }
            index += 1
        }
        return false
    }

    /// Parses destination host and remote command from OpenSSH arguments passed by `git`.
    public static func extractHostAndCommand(from sshArgs: [String]) -> (host: String, remoteCommand: String) {
        var positionals: [String] = []
        var index = 0
        var isAfterEndOfOptions = false
        while index < sshArgs.count {
            let arg = sshArgs[index]
            if !isAfterEndOfOptions {
                if arg == "--" {
                    isAfterEndOfOptions = true
                    index += 1
                    continue
                }
                if optionsWithArgument.contains(arg) {
                    index += 2
                    continue
                }
                if arg.hasPrefix("-") {
                    index += 1
                    continue
                }
            }
            positionals.append(arg)
            index += 1
        }
        let host = positionals.first ?? ""
        let remoteCommand = positionals.dropFirst().joined(separator: " ")
        return (host, remoteCommand)
    }

    /// Connects to `gate.sock` and waits until the user approves, rejects, or cancels.
    /// Returns `nil` when `gate.sock` is unavailable (e.g., daemon stopped), allowing graceful fallback to `/usr/bin/ssh`.
    public static func requestApproval(socketPath: String, sshArgs: [String]) -> GateServerReply? {
        guard let clientFD = UnixDomainSocketSupport.connectUnixSocket(path: socketPath) else {
            return nil
        }
        defer { close(clientFD) }

        let (host, remoteCommand) = extractHostAndCommand(from: sshArgs)
        let payload = GateClientRequest(sshArgs: sshArgs, hostSummary: host, remoteCommand: remoteCommand)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard var requestData = try? encoder.encode(payload) else { return nil }
        requestData.append(0x0A)
        guard UnixDomainSocketSupport.writeAll(fd: clientFD, data: requestData) else { return nil }

        return readGateReplyLine(from: clientFD)
    }

    /// Replaces the current process in-place with `/usr/bin/ssh`, preserving the exact PID (`boundPID`)
    /// so the single-use `GateApprovalGrant` matches `LOCAL_PEERPID` cleanly without a second prompt.
    public static func execSSH(sshArgs: [String], sshBinary: String = "/usr/bin/ssh") -> Never {
        let fullArgs = [sshBinary] + sshArgs
        var cStrings = fullArgs.map { strdup($0) }
        cStrings.append(nil)
        execv(sshBinary, &cStrings)
        let errorCode = errno
        fputs("enclave-ssh-queue: \(sshBinary) 실행 실패 (errno=\(errorCode): \(String(cString: strerror(errorCode))))\n", stderr)
        _exit(127)
    }

    /// Probes whether `gate.sock` is currently accepting connections.
    public static func isGateListening(socketPath: String) -> Bool {
        guard let probeFD = UnixDomainSocketSupport.connectUnixSocket(path: socketPath) else {
            return false
        }
        close(probeFD)
        return true
    }

    private static let maxReplyLineBytes = 64 * 1024

    private static func readGateReplyLine(from clientFD: Int32) -> GateServerReply {
        var responseData = Data()
        var byte: UInt8 = 0
        while responseData.count < maxReplyLineBytes {
            let bytesRead = read(clientFD, &byte, 1)
            if bytesRead < 0 {
                if errno == EINTR { continue }
                return GateServerReply(decision: .error, message: "게이트 소켓 읽기 오류")
            }
            if bytesRead == 0 {
                return GateServerReply(decision: .error, message: "게이트 데몬 연결이 종료되었습니다.")
            }
            if byte == 0x0A { break }
            responseData.append(byte)
        }
        guard !responseData.isEmpty,
              let reply = try? JSONDecoder().decode(GateServerReply.self, from: responseData)
        else {
            return GateServerReply(decision: .error, message: "게이트 응답 해석 실패")
        }
        return reply
    }
}
