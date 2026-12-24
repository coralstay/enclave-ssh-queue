// ---
// title: CLIAutostartAndGateCommands
// description: CLI 에이전트 소켓 프로브·LaunchAgent 자동 실행·Git 사전 연결 게이트 명령 핸들러
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] autostart, ssh-gate, gate, 에이전트 소켓 프로브 핸들러를 main.swift에서 분리해
//   macOS LaunchAgent 및 Git core.sshCommand 연동 로직을 독립적으로 유지한다.
// [동작] LaunchAgent plist 생성·bootstrap, gate.sock 승인 대기 후 execv, core.sshCommand 등록·해제·조회를 처리한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift 및 make smoke-host로 검증한다.
// [한계] launchctl bootstrap/bootout은 호스트 macOS GUI 로그인 세션(gui/<uid>) 환경에서만 동작한다.

import Darwin
import EnclaveSSHQueueCore
import Foundation

private let launchAgentLabel = "com.coralstay.enclave-ssh-queue"

private struct GateStatusDTO: Encodable {
    let gate_socket_path: String
    let gate_listening: Bool
    let git_core_ssh_command: String
    let git_gate_installed: Bool
}

internal func probeAgentSocket(socketPath: String) -> (running: Bool, identityCount: Int, error: String?) {
    let socketFD = socket(AF_UNIX, SOCK_STREAM, 0)
    guard socketFD >= 0 else { return (false, 0, "socket 생성 실패") }
    defer { close(socketFD) }

    guard connectAgentSocket(fd: socketFD, socketPath: socketPath) else {
        return (false, 0, nil)
    }
    guard let requestFrame = try? SSHAgentFrameBuffer.encodeFrame(Data([SSHAgentOpcode.requestIdentities.rawValue])) else {
        return (true, 0, "요청 인코딩 실패")
    }
    let bytesSent = requestFrame.withUnsafeBytes { raw in
        write(socketFD, raw.baseAddress, raw.count)
    }
    guard bytesSent == requestFrame.count else {
        return (true, 0, "요청 전송 실패")
    }
    return readIdentityCountResponse(from: socketFD)
}

internal func handleAutostart(args: CLIArgs, socketURL: URL) throws -> Int32 {
    guard let action = args.positional.first else {
        fputs("오류: autostart 서브명령을 지정하세요 (install | uninstall | status).\n", stderr)
        return 2
    }

    let plistURL = launchAgentPlistURL()
    let domainTarget = "gui/\(getuid())"
    let serviceTarget = "\(domainTarget)/\(launchAgentLabel)"

    switch action {
    case "install":
        return try installAutostartLaunchAgent(
            args: args,
            plistURL: plistURL,
            domainTarget: domainTarget,
            serviceTarget: serviceTarget
        )
    case "uninstall":
        _ = runLaunchctl(["bootout", serviceTarget])
        if FileManager.default.fileExists(atPath: plistURL.path) {
            try FileManager.default.removeItem(at: plistURL)
        }
        print("자동 실행 해제 완료: \(plistURL.path)")
        return 0
    case "status":
        let installed = FileManager.default.fileExists(atPath: plistURL.path)
        let loaded = runLaunchctl(["print", serviceTarget]) == 0
        let probe = probeAgentSocket(socketPath: socketURL.path)
        print("LaunchAgent 파일: \(installed ? "등록됨 (\(plistURL.path))" : "미등록")")
        print("launchd 서비스: \(loaded ? "로드됨" : "미로드")")
        print("소켓 상태: \(probe.running ? "실행 중 (공개키 \(probe.identityCount)개)" : "중지됨")")
        return (installed && probe.running) ? 0 : 1
    default:
        fputs("오류: 알 수 없는 autostart 명령입니다: \(action) (install | uninstall | status)\n", stderr)
        return 2
    }
}

internal func readGitCoreSSHCommand() -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
    process.arguments = ["config", "--global", "--get", "core.sshCommand"]
    let outputPipe = Pipe()
    process.standardOutput = outputPipe
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return "" }
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { return "" }
    let data = outputPipe.fileHandleForReading.readDataToEndOfFile()
    return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

internal func handleSSHGate(sshArgs: [String], defaultGateURL: URL) -> Int32 {
    let environment = ProcessInfo.processInfo.environment
    let sshBinary = environment["ENCLAVE_SSH_QUEUE_SSH_BIN"] ?? "/usr/bin/ssh"

    if PreConnectGateClient.shouldBypassGate(sshArgs: sshArgs, environment: environment) {
        PreConnectGateClient.execSSH(sshArgs: sshArgs, sshBinary: sshBinary)
    }

    let gateSocketPath = resolveGateSocketPath(environment: environment, defaultGateURL: defaultGateURL)
    guard let reply = PreConnectGateClient.requestApproval(socketPath: gateSocketPath, sshArgs: sshArgs) else {
        PreConnectGateClient.execSSH(sshArgs: sshArgs, sshBinary: sshBinary)
    }

    switch reply.decision {
    case .approved, .bypass:
        PreConnectGateClient.execSSH(sshArgs: sshArgs, sshBinary: sshBinary)
    case .splitRequested:
        let detail = reply.message.isEmpty ? SplitFeedbackFormatter.actionMarker : reply.message
        fputs("\(detail)\n", stderr)
        return SplitFeedbackFormatter.splitExitCode
    case .rejected:
        let detail = reply.message.isEmpty ? "사용자가 원격 연결 승인 요청을 거절했습니다." : reply.message
        fputs("enclave-ssh-queue: \(detail)\n", stderr)
        return 1
    case .error:
        let detail = reply.message.isEmpty ? "게이트 승인 대기 중 오류가 발생했습니다." : reply.message
        fputs("enclave-ssh-queue: \(detail)\n", stderr)
        return 1
    }
}

internal func handleGateConfig(args: CLIArgs, gateURL: URL) throws -> Int32 {
    let action = args.positional.first ?? "status"
    switch action {
    case "install":
        return try installGlobalSSHGateConfig()
    case "uninstall":
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["config", "--global", "--unset", "core.sshCommand"]
        try process.run()
        process.waitUntilExit()
        print("연결 전 승인 게이트 해제 완료 (git config --global core.sshCommand 제거).")
        return 0
    case "status":
        return try reportGateStatus(args: args, gateURL: gateURL)
    default:
        fputs("오류: 알 수 없는 gate 명령입니다: \(action) (install | uninstall | status)\n", stderr)
        return 2
    }
}

private func connectAgentSocket(fd: Int32, socketPath: String) -> Bool {
    let pathBytes = Array(socketPath.utf8)
    var address = sockaddr_un()
    let maxLength = MemoryLayout.size(ofValue: address.sun_path) - 1
    guard pathBytes.count <= maxLength else { return false }

    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutablePointer(to: &address.sun_path) { pointer in
        pointer.withMemoryRebound(to: UInt8.self, capacity: pathBytes.count + 1) { destination in
            for (index, byte) in pathBytes.enumerated() {
                destination[index] = byte
            }
            destination[pathBytes.count] = 0
        }
    }
    let connectResult = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPointer in
            connect(fd, sockPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    return connectResult == 0
}

private func readIdentityCountResponse(from fd: Int32) -> (running: Bool, identityCount: Int, error: String?) {
    var frameBuffer = SSHAgentFrameBuffer()
    var chunk = [UInt8](repeating: 0, count: 4096)
    while true {
        let bytesRead = read(fd, &chunk, chunk.count)
        if bytesRead <= 0 { return (true, 0, "응답 읽기 실패") }
        do {
            try frameBuffer.append(Data(chunk.prefix(bytesRead)))
            guard let frame = try frameBuffer.nextFrame() else { continue }
            var reader = SSHBufferReader(frame)
            let opcode = try reader.readUInt8()
            guard opcode == SSHAgentOpcode.identitiesAnswer.rawValue else {
                return (true, 0, "예상치 못한 응답 코드: \(opcode)")
            }
            return (true, Int(try reader.readUInt32()), nil)
        } catch {
            return (true, 0, "응답 파싱 실패: \(error)")
        }
    }
}

private func launchAgentPlistURL() -> URL {
    URL(fileURLWithPath: NSHomeDirectory())
        .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        .appendingPathComponent("\(launchAgentLabel).plist")
}

private func runLaunchctl(_ arguments: [String]) -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    process.arguments = arguments
    process.standardOutput = Pipe()
    process.standardError = Pipe()
    do {
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus
    } catch {
        return -1
    }
}

private func installAutostartLaunchAgent(
    args: CLIArgs,
    plistURL: URL,
    domainTarget: String,
    serviceTarget: String
) throws -> Int32 {
    let executablePath = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
    var programArgs = [executablePath, "serve"]
    if let customDir = args.options["--data-dir"] {
        programArgs.append(contentsOf: ["--data-dir", (customDir as NSString).expandingTildeInPath])
    }
    if let customSock = args.options["--socket"] {
        programArgs.append(contentsOf: ["--socket", (customSock as NSString).expandingTildeInPath])
    }

    let logsDirectory = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Logs", isDirectory: true)
    try FileManager.default.createDirectory(at: logsDirectory, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    let logFilePath = logsDirectory.appendingPathComponent("enclave-ssh-queue.log").path

    let plistDictionary: [String: Any] = [
        "Label": launchAgentLabel,
        "ProgramArguments": programArgs,
        "RunAtLoad": true,
        "KeepAlive": true,
        "ProcessType": "Interactive",
        "StandardOutPath": logFilePath,
        "StandardErrorPath": logFilePath,
    ]
    let plistData = try PropertyListSerialization.data(fromPropertyList: plistDictionary, format: .xml, options: 0)
    try plistData.write(to: plistURL, options: .atomic)

    _ = runLaunchctl(["bootout", serviceTarget])
    var bootResult = runLaunchctl(["bootstrap", domainTarget, plistURL.path])
    if bootResult != 0 {
        for delayMicros in [250_000, 500_000] {
            usleep(useconds_t(delayMicros))
            bootResult = runLaunchctl(["bootstrap", domainTarget, plistURL.path])
            if bootResult == 0 { break }
        }
    }
    if bootResult != 0 {
        fputs("경고: launchctl bootstrap 반환 코드 \(bootResult) — 로그인 세션에서 수동 확인이 필요할 수 있습니다.\n", stderr)
    }
    print("자동 실행 등록 완료: \(plistURL.path)")
    print("실행 바이너리: \(executablePath)")
    print("로그 파일: \(logFilePath)")
    return 0
}

private func resolveGateSocketPath(environment: [String: String], defaultGateURL: URL) -> String {
    if let explicitGate = environment["ENCLAVE_SSH_QUEUE_GATE_SOCK"], !explicitGate.isEmpty {
        return explicitGate
    }
    if let agentSocket = environment["SSH_AUTH_SOCK"], agentSocket.hasSuffix("/agent.sock") {
        return PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: URL(fileURLWithPath: agentSocket)).path
    }
    return defaultGateURL.path
}

private func installGlobalSSHGateConfig() throws -> Int32 {
    let preferredAppBin = "/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue"
    let binaryPath = FileManager.default.isExecutableFile(atPath: preferredAppBin)
        ? preferredAppBin
        : URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path

    let safeShellChars = CharacterSet(
        charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-"
    )
    let needsQuoting = !binaryPath.unicodeScalars.allSatisfy { safeShellChars.contains($0) }
    let escapedBinary = needsQuoting ? DiffViewerLauncher.shellSingleQuote(binaryPath) : binaryPath
    let configValue = "\(escapedBinary) ssh-gate"

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
    process.arguments = ["config", "--global", "core.sshCommand", configValue]
    try process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
        fputs("오류: git config --global core.sshCommand 등록에 실패했습니다.\n", stderr)
        return 1
    }
    print("연결 전 승인 게이트 등록 완료: core.sshCommand = \(configValue)")
    print("이제 git push / pull / fetch 시 GitHub 연결 전 아웃박스에서 무제한 대기하며, 승인 즉시 접속합니다.")
    return 0
}

private func reportGateStatus(args: CLIArgs, gateURL: URL) throws -> Int32 {
    let isListening = PreConnectGateClient.isGateListening(socketPath: gateURL.path)
    let configuredCommand = readGitCoreSSHCommand()
    let isInstalled = configuredCommand.contains("ssh-gate")
    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(
            GateStatusDTO(
                gate_socket_path: gateURL.path,
                gate_listening: isListening,
                git_core_ssh_command: configuredCommand,
                git_gate_installed: isInstalled
            )
        )
        print(String(decoding: data, as: UTF8.self))
    } else {
        print("게이트 소켓: \(gateURL.path) (\(isListening ? "실행 중" : "중지됨"))")
        print("Git core.sshCommand: \(configuredCommand.isEmpty ? "미설정" : configuredCommand)")
    }
    return (isListening && isInstalled) ? 0 : 1
}
