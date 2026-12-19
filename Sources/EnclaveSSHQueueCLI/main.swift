// ---
// title: main
// description: enclave-ssh-queue 명령줄 인터페이스 진입점 (serve · autostart · gate · ssh-gate · blast · diff · identity · keygen · keys · outbox · status · ssh-config)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-18'
// ---
// [왜] GUI 메뉴바 데몬 실행(serve), Secure Enclave 키 정책별 생성(toggle-click/auto-sign), 영속 아웃박스 조회(outbox),
//   상태 점검과 설정 출력을 표준 POSIX/GNU CLI 계약(--help, --version, --json)으로 단일 바이너리에서 제공해야 한다.
// [동작] 명령줄 인자를 파싱해 각 서브커맨드를 실행하고, serve 호출 시 MenuBarAgentRunner로 앱을 기동한다.
// [확인] cli-audit --strict 검사, --help/--version 및 각 서브커맨드 실행으로 검증한다.
// [한계] keygen은 Apple Secure Enclave 하드웨어가 활성화된 호스트 macOS 환경에서만 성공한다.

import AppKit
import Darwin
import EnclaveSSHQueueCore
import Foundation

private let appVersion = "0.5.2"

private struct CLIParseError: Error {
    let message: String
}

private struct CLIArgs {
    let command: String
    let positional: [String]
    let options: [String: String]
    let flags: Set<String>
}

private func printHelp() {
    let text = """
    enclave-ssh-queue \(appVersion) — Apple Secure Enclave SSH 에이전트 (Touch ID 1회 토글 · 트랜잭션 아웃박스 · 클릭 승인)

    사용법:
      enclave-ssh-queue <서브커맨드> [옵션]

    서브커맨드:
      serve        메뉴바 아웃박스 UI와 유닉스 도메인 소켓 SSH 에이전트·사전 승인 게이트를 실행합니다.
      autostart    macOS 로그인 시 자동 실행(LaunchAgent)을 설치·해제·조회합니다.
      gate         Git 연결 전 승인 대기 게이트(core.sshCommand = enclave-ssh-queue ssh-gate)를 설치·해제·점검합니다.
      ssh-gate     core.sshCommand 내부 진입점 (연결 전 승인 대기 후 동일 PID로 /usr/bin/ssh 실행).
      blast        Git 수정 파일·수정 함수·1-depth 참조 파일(전수 표시) 및 3~5파일 [업무이름] 분할 계획을 점검합니다.
      diff         특정 수정/참조 파일의 불변 Git Diff를 터미널·VS Code·iTerm2+nvim 뷰어로 엽니다.
      identity     사람·기계(AI) GitHub 인증·서명 키 세트 전 생애주기를 선언적으로 관리합니다.
      keygen       Apple Secure Enclave P-256 키를 생성하고 OpenSSH 공개키를 출력합니다.
      keys         관리 중인 Secure Enclave 키 목록과 승인 정책을 출력합니다.
      outbox       영속 트랜잭션 아웃박스(outbox.db) 서명 요청·한줄 사유·링크 감사 이력을 조회합니다.
      export-pub   지정한 키의 OpenSSH 공개키(.pub) 한 줄을 출력합니다.
      delete-key   지정한 키를 로컬 저장소에서 삭제합니다.
      status       에이전트 소켓 동작 여부와 노출 중인 공개키 개수를 점검합니다.
      ssh-config   ~/.ssh/config에 추가할 Host github.com 설정 조각을 출력합니다.

    공통 옵션:
      --data-dir <경로>    키·소켓·아웃박스 기본 디렉터리 (기본: ~/Library/Application Support/enclave-ssh-queue)
      --socket <경로>      SSH 에이전트 소켓 경로 지정 (기본: <data-dir>/agent.sock)
      --json               기계 판독용 JSON 출력 (blast, gate status, keys, outbox, status, identity verify/status)
      -h, --help           도움말 출력
      -V, --version        버전 출력

    serve 옵션:
      --open-window        시작 직후 메뉴바 아웃박스 팝오버를 자동으로 엽니다.

    autostart 사용법:
      enclave-ssh-queue autostart install    로그인 시 자동 실행(KeepAlive) 등록 및 즉시 기동
      enclave-ssh-queue autostart uninstall  자동 실행 해제 및 중지
      enclave-ssh-queue autostart status     LaunchAgent 등록 및 실행 상태 확인

    gate 사용법 (GitHub 120초 유휴 만료 원천 차단):
      enclave-ssh-queue gate install         git config --global core.sshCommand에 ssh-gate 자동 등록
      enclave-ssh-queue gate uninstall       git config --global --unset core.sshCommand 해제
      enclave-ssh-queue gate status          gate.sock 실행 여부 및 core.sshCommand 설정 상태 확인

    blast 사용법 (3~5파일 압축 폭발 반경 사전 점검 및 [업무이름] 분할 계획):
      enclave-ssh-queue blast [--repo <경로>] [--staged | --unpushed | --head] [--max-files N] [--max-refs M] [--work <업무이름>] [--plan-split] [--fail-on-large] [--json]
      (기본 상한: --max-files 5, --max-refs 15 · --fail-on-large 초과 시 종료 코드 3 · 기본 범위: 미푸시→브랜치→최신 커밋)

    diff 사용법 (승인 대상 파일의 불변 Git Diff 열기):
      enclave-ssh-queue diff <상대경로> [--repo <경로>] [--staged | --unpushed | --head] [--viewer builtin|vscode|iterm-nvim|system] [--ref]
      (기본 뷰어: --viewer builtin · --ref 지정 시 1-depth 참조 파일의 매칭 심볼 줄을 읽기 전용으로 열기)

    identity 사용법:
      enclave-ssh-queue identity init [--agents a,b] [--human-signing-policy toggle-click|biometry-timed] [--human-signers-file <경로>] [--force]
      enclave-ssh-queue identity apply [--dry-run] [--register-github]
      enclave-ssh-queue identity verify [--json]
      enclave-ssh-queue identity status [--json]
      (--config <경로>로 기본 ~/.config/enclave-ssh-queue/identities.json 위치 변경 가능)

    keygen 옵션:
      --name <이름>        키 이름 (필수, 예: github-auth, git-signing, ai-antigravity)
      --policy <정책>      승인 정책: toggle-click (기본, 사람 키) | auto-sign (AI 키) | biometry-timed (5분 하드웨어 제한)
      --no-biometry        --policy auto-sign 별칭

    outbox 옵션:
      --limit <개수>       조회할 최근 레코드 개수 (기본: 20)
      --pending            현재 승인 대기(ENQUEUED/SIGNING) 중인 요청만 한줄 사유·링크와 함께 출력
    """
    print(text)
}

private func parseArgs(_ rawArgs: [String]) -> Result<CLIArgs, CLIParseError> {
    let filteredArgs = rawArgs.filter { !$0.hasPrefix("-psn_") }
    if filteredArgs.isEmpty {
        if Bundle.main.bundleURL.pathExtension == "app" {
            return .success(CLIArgs(command: "serve", positional: [], options: [:], flags: []))
        }
        return .success(CLIArgs(command: "help", positional: [], options: [:], flags: []))
    }
    let first = filteredArgs[0]
    if first == "-h" || first == "--help" {
        return .success(CLIArgs(command: "help", positional: [], options: [:], flags: []))
    }
    if first == "-V" || first == "--version" {
        return .success(CLIArgs(command: "version", positional: [], options: [:], flags: []))
    }
    if first == "ssh-gate" {
        // Pass every SSH flag verbatim (e.g. -o, -p, -i, host, remote command) untouched.
        return .success(CLIArgs(command: "ssh-gate", positional: Array(filteredArgs.dropFirst()), options: [:], flags: []))
    }
    if first.hasPrefix("-") {
        return .failure(CLIParseError(message: "알 수 없는 옵션입니다: \(first) (--help 참조)"))
    }

    let valueOptions: Set<String> = [
        "--data-dir", "--socket", "--name", "--policy", "--limit",
        "--config", "--agents", "--human-signing-policy", "--human-signers-file",
        "--repo", "--max-files", "--max-refs", "--work", "--viewer",
    ]
    let boolFlags: Set<String> = [
        "--json", "--no-biometry", "--open-window", "--pending",
        "--dry-run", "--force", "--register-github", "-h", "--help",
        "--staged", "--unpushed", "--head", "--fail-on-large",
        "--plan-split", "--ref",
    ]

    var positional: [String] = []
    var options: [String: String] = [:]
    var flags: Set<String> = []

    var index = 1
    var endOfOptions = false
    while index < filteredArgs.count {
        let token = filteredArgs[index]
        if endOfOptions {
            positional.append(token)
            index += 1
            continue
        }
        if token == "--" {
            endOfOptions = true
            index += 1
            continue
        }
        if token.hasPrefix("--"), let eqIdx = token.firstIndex(of: "=") {
            let key = String(token[..<eqIdx])
            let val = String(token[token.index(after: eqIdx)...])
            if valueOptions.contains(key) {
                options[key] = val
                index += 1
                continue
            }
            return .failure(CLIParseError(message: "알 수 없는 옵션입니다: \(key) (--help 참조)"))
        }
        if valueOptions.contains(token) {
            guard index + 1 < filteredArgs.count else {
                return .failure(CLIParseError(message: "옵션 \(token)에 값이 필요합니다."))
            }
            let nextVal = filteredArgs[index + 1]
            if valueOptions.contains(nextVal) || boolFlags.contains(nextVal) || nextVal == "--" {
                return .failure(CLIParseError(message: "옵션 \(token)에 값이 필요합니다 (다음 토큰이 옵션 '\(nextVal)'입니다)."))
            }
            options[token] = nextVal
            index += 2
        } else if boolFlags.contains(token) {
            flags.insert(token)
            index += 1
        } else if token.hasPrefix("-") {
            return .failure(CLIParseError(message: "알 수 없는 옵션입니다: \(token) (--help 참조)"))
        } else {
            positional.append(token)
            index += 1
        }
    }

    return .success(CLIArgs(command: first, positional: positional, options: options, flags: flags))
}

private func resolvePaths(_ args: CLIArgs) -> (dataDir: URL, socketURL: URL) {
    let dataDir: URL
    if let customDir = args.options["--data-dir"] {
        dataDir = URL(fileURLWithPath: (customDir as NSString).expandingTildeInPath, isDirectory: true)
    } else {
        dataDir = SecureEnclaveKeyStore.defaultBaseDirectory()
    }
    let socketURL: URL
    if let customSock = args.options["--socket"] {
        socketURL = URL(fileURLWithPath: (customSock as NSString).expandingTildeInPath)
    } else {
        socketURL = dataDir.appendingPathComponent("agent.sock")
    }
    return (dataDir, socketURL)
}

private func probeAgentSocket(socketPath: String) -> (running: Bool, identityCount: Int, error: String?) {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else {
        return (false, 0, "socket 생성 실패")
    }
    defer { close(fd) }

    var addr = sockaddr_un()
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(socketPath.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    guard pathBytes.count <= maxLen else {
        return (false, 0, "소켓 경로 길이 초과")
    }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: UInt8.self, capacity: pathBytes.count + 1) { dst in
            for (i, b) in pathBytes.enumerated() { dst[i] = b }
            dst[pathBytes.count] = 0
        }
    }

    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard rc == 0 else {
        return (false, 0, nil)
    }

    guard let reqFrame = try? SSHAgentFrameBuffer.encodeFrame(Data([SSHAgentOpcode.requestIdentities.rawValue])) else {
        return (true, 0, "요청 인코딩 실패")
    }
    let sent = reqFrame.withUnsafeBytes { raw in
        write(fd, raw.baseAddress, raw.count)
    }
    guard sent == reqFrame.count else {
        return (true, 0, "요청 전송 실패")
    }

    var buf = SSHAgentFrameBuffer()
    var chunk = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = read(fd, &chunk, chunk.count)
        if n <= 0 { return (true, 0, "응답 읽기 실패") }
        do {
            try buf.append(Data(chunk.prefix(n)))
            if let frame = try buf.nextFrame() {
                var reader = SSHBufferReader(frame)
                let opcode = try reader.readUInt8()
                guard opcode == SSHAgentOpcode.identitiesAnswer.rawValue else {
                    return (true, 0, "예상치 못한 응답 코드: \(opcode)")
                }
                let count = Int(try reader.readUInt32())
                return (true, count, nil)
            }
        } catch {
            return (true, 0, "응답 파싱 실패: \(error)")
        }
    }
}

private let launchAgentLabel = "com.coralstay.enclave-ssh-queue"

private func launchAgentPlistURL() -> URL {
    URL(fileURLWithPath: NSHomeDirectory())
        .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        .appendingPathComponent("\(launchAgentLabel).plist")
}

private func runLaunchctl(_ arguments: [String]) -> Int32 {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    proc.arguments = arguments
    proc.standardOutput = Pipe()
    proc.standardError = Pipe()
    do {
        try proc.run()
        proc.waitUntilExit()
        return proc.terminationStatus
    } catch {
        return -1
    }
}

private func handleAutostart(args: CLIArgs, socketURL: URL) throws -> Int32 {
    guard let action = args.positional.first else {
        fputs("오류: autostart 서브명령을 지정하세요 (install | uninstall | status).\n", stderr)
        return 2
    }

    let plistURL = launchAgentPlistURL()
    let domainTarget = "gui/\(getuid())"
    let serviceTarget = "\(domainTarget)/\(launchAgentLabel)"

    switch action {
    case "install":
        let executablePath = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
        var programArgs = [executablePath, "serve"]
        if let customDir = args.options["--data-dir"] {
            programArgs.append(contentsOf: ["--data-dir", (customDir as NSString).expandingTildeInPath])
        }
        if let customSock = args.options["--socket"] {
            programArgs.append(contentsOf: ["--socket", (customSock as NSString).expandingTildeInPath])
        }

        let logsDir = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Logs", isDirectory: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(
            at: plistURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let logFile = logsDir.appendingPathComponent("enclave-ssh-queue.log").path

        let plistDict: [String: Any] = [
            "Label": launchAgentLabel,
            "ProgramArguments": programArgs,
            "RunAtLoad": true,
            "KeepAlive": true,
            "ProcessType": "Interactive",
            "StandardOutPath": logFile,
            "StandardErrorPath": logFile,
        ]
        let plistData = try PropertyListSerialization.data(
            fromPropertyList: plistDict,
            format: .xml,
            options: 0
        )
        try plistData.write(to: plistURL, options: .atomic)

        _ = runLaunchctl(["bootout", serviceTarget])
        var bootRC = runLaunchctl(["bootstrap", domainTarget, plistURL.path])
        // launchd bootout tears down asynchronously; retry briefly on transient EIO (5) / EALREADY.
        if bootRC != 0 {
            for delayUs in [250_000, 500_000] {
                usleep(useconds_t(delayUs))
                bootRC = runLaunchctl(["bootstrap", domainTarget, plistURL.path])
                if bootRC == 0 { break }
            }
        }
        if bootRC != 0 {
            fputs("경고: launchctl bootstrap 반환 코드 \(bootRC) — 로그인 세션에서 수동 확인이 필요할 수 있습니다.\n", stderr)
        }
        print("자동 실행 등록 완료: \(plistURL.path)")
        print("실행 바이너리: \(executablePath)")
        print("로그 파일: \(logFile)")
        return 0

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

private func registerKeysOnGitHubIfMissing(
    profile: IdentityProfile,
    manager: IdentityManager,
    keyStore: SecureEnclaveKeyStore
) {
    let ghPath = ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"].first {
        FileManager.default.isExecutableFile(atPath: $0)
    }
    guard let gh = ghPath else {
        fputs("경고: gh 명령을 찾을 수 없어 GitHub 자동 키 등록을 건너뜁니다.\n", stderr)
        return
    }
    let existingProc = Process()
    existingProc.executableURL = URL(fileURLWithPath: gh)
    existingProc.arguments = ["ssh-key", "list"]
    let outPipe = Pipe()
    existingProc.standardOutput = outPipe
    existingProc.standardError = Pipe()
    var existingText = ""
    if (try? existingProc.run()) != nil {
        existingProc.waitUntilExit()
        existingText = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    }

    let sshDir = manager.resolvePath(profile.sshDirectory)
    let byName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })
    for spec in profile.identities {
        guard let meta = byName[spec.name] else { continue }
        let parts = meta.publicKeyOpenSSH.split(separator: " ")
        let suffix = parts.count >= 2 ? String(parts[1].suffix(8)) : ""
        if !suffix.isEmpty && existingText.contains(suffix) {
            print("GitHub 이미 등록됨: \(spec.name)")
            continue
        }
        let pubPath = sshDir.appendingPathComponent(spec.publicKeyFilename).path
        let keyType = spec.role == .humanAuth ? "authentication" : "signing"
        let title = "\(spec.name) (enclave-ssh-queue)"
        let addProc = Process()
        addProc.executableURL = URL(fileURLWithPath: gh)
        addProc.arguments = ["ssh-key", "add", pubPath, "--type", keyType, "--title", title]
        if (try? addProc.run()) != nil {
            addProc.waitUntilExit()
            if addProc.terminationStatus == 0 {
                print("GitHub 키 등록 완료: \(spec.name) (\(keyType))")
            } else {
                fputs("경고: GitHub 키 등록 실패 (\(spec.name), exit \(addProc.terminationStatus))\n", stderr)
            }
        }
    }
}

private func handleIdentity(args: CLIArgs, dataDir: URL, socketURL: URL) throws -> Int32 {
    guard let action = args.positional.first else {
        fputs("오류: identity 서브명령을 지정하세요 (init | apply | verify | status).\n", stderr)
        return 2
    }

    let profileURL: URL? = args.options["--config"].map {
        URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath)
    }
    let manager = IdentityManager(profileURL: profileURL, socketURL: socketURL)

    switch action {
    case "init":
        let humanSigningPolicy: KeyApprovalPolicy
        if let rawPol = args.options["--human-signing-policy"] {
            guard let parsed = KeyApprovalPolicy(rawValue: rawPol), parsed != .autoSign else {
                fputs("오류: --human-signing-policy는 toggle-click 또는 biometry-timed만 허용됩니다.\n", stderr)
                return 2
            }
            humanSigningPolicy = parsed
        } else {
            humanSigningPolicy = .toggleClick
        }
        let agents: [String]
        if let rawAgents = args.options["--agents"] {
            agents = rawAgents.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }
        } else {
            agents = ["ai-antigravity", "ai-claude-code"]
        }
        let profile = IdentityProfile.defaultProfile(
            humanSigningPolicy: humanSigningPolicy,
            agentNames: agents,
            humanSignersPath: args.options["--human-signers-file"]
        )
        let saved = try manager.initProfile(profile, force: args.flags.contains("--force"))
        print("신원 프로파일 생성 완료: \(saved.path)")
        print("다음 단계: enclave-ssh-queue identity apply --dry-run")
        return 0

    case "apply":
        let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
        let dryRun = args.flags.contains("--dry-run")
        let report = try manager.apply(keyStore: store, dryRun: dryRun)
        if !dryRun && args.flags.contains("--register-github") {
            let profile = try manager.loadProfile()
            registerKeysOnGitHubIfMissing(profile: profile, manager: manager, keyStore: store)
        }
        if args.flags.contains("--json") {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(report)
            print(String(decoding: data, as: UTF8.self))
        } else {
            let prefix = dryRun ? "[미리보기] " : ""
            print("\(prefix)신규 생성 키: \(report.createdKeys.isEmpty ? "없음" : report.createdKeys.joined(separator: ", "))")
            print("\(prefix)기존 유지 키: \(report.existingKeys.isEmpty ? "없음" : report.existingKeys.joined(separator: ", "))")
            print("\(prefix)갱신 파일 \(report.updatedFiles.count)건 · 변경 없음 \(report.unchangedFiles.count)건")
            for w in report.warnings {
                fputs("경고: \(w)\n", stderr)
            }
        }
        return 0

    case "status":
        let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
        let rows = try manager.status(keyStore: store)
        if args.flags.contains("--json") {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(rows)
            print(String(decoding: data, as: UTF8.self))
        } else {
            for r in rows {
                let st = (r.presentInStore && r.pubFileMatches && r.allowedSignersSynced) ? "OK" : "NEEDS_APPLY"
                print("\(st)\t\(r.name)\t\(r.role.rawValue)\t\(r.policy.rawValue)\t\(r.fingerprintSHA256 ?? "-")")
            }
        }
        return 0

    case "verify":
        let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
        let report = try manager.verify(keyStore: store)
        if args.flags.contains("--json") {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(report)
            print(String(decoding: data, as: UTF8.self))
        } else {
            for item in report.checks {
                print("[\(item.passed ? "PASS" : "FAIL")] \(item.check): \(item.detail)")
            }
            print(report.ok ? "결과: ALL PASS (\(report.checks.count)건)" : "결과: FAILED")
        }
        return report.ok ? 0 : 1

    default:
        fputs("오류: 알 수 없는 identity 명령입니다: \(action) (init | apply | verify | status)\n", stderr)
        return 2
    }
}

private func readGitCoreSSHCommand() -> String {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/git")
    proc.arguments = ["config", "--global", "--get", "core.sshCommand"]
    let outPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = FileHandle.nullDevice
    guard (try? proc.run()) != nil else { return "" }
    proc.waitUntilExit()
    guard proc.terminationStatus == 0 else { return "" }
    let data = outPipe.fileHandleForReading.readDataToEndOfFile()
    return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

private func handleSSHGate(sshArgs: [String], defaultGateURL: URL) -> Int32 {
    let env = ProcessInfo.processInfo.environment
    let sshBinary = env["ENCLAVE_SSH_QUEUE_SSH_BIN"] ?? "/usr/bin/ssh"

    if PreConnectGateClient.shouldBypassGate(sshArgs: sshArgs, environment: env) {
        PreConnectGateClient.execSSH(sshArgs: sshArgs, sshBinary: sshBinary)
    }

    let gateSocketPath: String
    if let explicitGate = env["ENCLAVE_SSH_QUEUE_GATE_SOCK"], !explicitGate.isEmpty {
        gateSocketPath = explicitGate
    } else if let agentSock = env["SSH_AUTH_SOCK"], agentSock.hasSuffix("/agent.sock") {
        gateSocketPath = PreConnectGateServer.siblingGateSocketURL(
            forAgentSocketURL: URL(fileURLWithPath: agentSock)
        ).path
    } else {
        gateSocketPath = defaultGateURL.path
    }

    guard let reply = PreConnectGateClient.requestApproval(socketPath: gateSocketPath, sshArgs: sshArgs) else {
        // Daemon not running or gate.sock unavailable: fall through to standard ssh cleanly.
        PreConnectGateClient.execSSH(sshArgs: sshArgs, sshBinary: sshBinary)
    }

    switch reply.decision {
    case .approved, .bypass:
        PreConnectGateClient.execSSH(sshArgs: sshArgs, sshBinary: sshBinary)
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

private func handleGateConfig(args: CLIArgs, gateURL: URL) throws -> Int32 {
    let action = args.positional.first ?? "status"
    switch action {
    case "install":
        let preferredAppBin = "/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue"
        let binPath: String
        if FileManager.default.isExecutableFile(atPath: preferredAppBin) {
            binPath = preferredAppBin
        } else {
            binPath = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
        }
        let safeShellChars = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-")
        let needsQuoting = !binPath.unicodeScalars.allSatisfy { safeShellChars.contains($0) }
        let escapedBin = needsQuoting ? DiffViewerLauncher.shellSingleQuote(binPath) : binPath
        let value = "\(escapedBin) ssh-gate"

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        proc.arguments = ["config", "--global", "core.sshCommand", value]
        try proc.run()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            fputs("오류: git config --global core.sshCommand 등록에 실패했습니다.\n", stderr)
            return 1
        }
        print("연결 전 승인 게이트 등록 완료: core.sshCommand = \(value)")
        print("이제 git push / pull / fetch 시 GitHub 연결 전 아웃박스에서 무제한 대기하며, 승인 즉시 접속합니다.")
        return 0

    case "uninstall":
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        proc.arguments = ["config", "--global", "--unset", "core.sshCommand"]
        try proc.run()
        proc.waitUntilExit()
        print("연결 전 승인 게이트 해제 완료 (git config --global core.sshCommand 제거).")
        return 0

    case "status":
        let listening = PreConnectGateClient.isGateListening(socketPath: gateURL.path)
        let configured = readGitCoreSSHCommand()
        let active = configured.contains("ssh-gate")
        if args.flags.contains("--json") {
            struct GateStatusDTO: Encodable {
                let gate_socket_path: String
                let gate_listening: Bool
                let git_core_ssh_command: String
                let git_gate_installed: Bool
            }
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            let data = try encoder.encode(
                GateStatusDTO(
                    gate_socket_path: gateURL.path,
                    gate_listening: listening,
                    git_core_ssh_command: configured,
                    git_gate_installed: active
                )
            )
            print(String(decoding: data, as: UTF8.self))
        } else {
            print("게이트 소켓: \(gateURL.path) (\(listening ? "실행 중" : "중지됨"))")
            print("Git core.sshCommand: \(configured.isEmpty ? "미설정" : configured)")
        }
        return (listening && active) ? 0 : 1

    default:
        fputs("오류: 알 수 없는 gate 명령입니다: \(action) (install | uninstall | status)\n", stderr)
        return 2
    }
}

private func sanitizeTerminalText(_ raw: String) -> String {
    // Strip ANSI CSI/OSC escape sequences and dangerous C0 control characters (keep tab/newline intact).
    var out = ""
    out.reserveCapacity(raw.count)
    let scalars = Array(raw.unicodeScalars)
    var i = 0
    while i < scalars.count {
        let sc = scalars[i]
        if sc.value == 0x1B {
            i += 1
            if i < scalars.count && scalars[i].value == 0x5B { // CSI: ESC [ ... final byte
                i += 1
                while i < scalars.count && !(scalars[i].value >= 0x40 && scalars[i].value <= 0x7E) {
                    i += 1
                }
                if i < scalars.count { i += 1 }
            }
            continue
        }
        if (sc.value < 0x20 && sc.value != 0x09 && sc.value != 0x0A) || sc.value == 0x7F {
            i += 1
            continue
        }
        out.unicodeScalars.append(sc)
        i += 1
    }
    return out
}

private func parseBlastScope(flags: Set<String>) -> Result<BlastScope, CLIParseError> {
    let scopeFlags = ["--staged", "--unpushed", "--head"].filter { flags.contains($0) }
    if scopeFlags.count > 1 {
        return .failure(CLIParseError(message: "범위 옵션은 하나만 지정할 수 있습니다: \(scopeFlags.joined(separator: ", "))"))
    }
    if flags.contains("--staged") { return .success(.staged) }
    if flags.contains("--unpushed") { return .success(.unpushed) }
    if flags.contains("--head") { return .success(.head) }
    return .success(.auto)
}

private func handleBlast(args: CLIArgs) throws -> Int32 {
    if !args.positional.isEmpty {
        fputs("오류: blast 서브커맨드는 위치 인자를 받지 않습니다: \(args.positional.joined(separator: " "))\n", stderr)
        return 2
    }
    let scope: BlastScope
    switch parseBlastScope(flags: args.flags) {
    case let .success(parsed):
        scope = parsed
    case let .failure(err):
        fputs("오류: \(err.message)\n", stderr)
        return 2
    }

    let maxFiles: Int
    if let rawMaxFiles = args.options["--max-files"] {
        guard let parsed = Int(rawMaxFiles), parsed >= 0 else {
            fputs("오류: --max-files는 0 이상의 정수여야 합니다: \(rawMaxFiles)\n", stderr)
            return 2
        }
        maxFiles = parsed
    } else {
        maxFiles = BlastRadiusReport.defaultLargeModifiedFileThreshold
    }

    let maxRefs: Int
    if let rawMaxRefs = args.options["--max-refs"] {
        guard let parsed = Int(rawMaxRefs), parsed >= 0 else {
            fputs("오류: --max-refs는 0 이상의 정수여야 합니다: \(rawMaxRefs)\n", stderr)
            return 2
        }
        maxRefs = parsed
    } else {
        maxRefs = BlastRadiusReport.defaultLargeReferencingFileThreshold
    }

    let repoPath = args.options["--repo"] ?? FileManager.default.currentDirectoryPath
    let explicitWork = args.options["--work"]
    let planSplit = args.flags.contains("--plan-split")
    let report = BlastRadiusAnalyzer.analyze(
        workingDirectory: repoPath,
        scope: scope,
        explicitWorkName: explicitWork,
        maxModifiedFiles: maxFiles
    )
    if report.repoRoot.isEmpty {
        fputs("오류: 유효한 Git 저장소가 아닙니다: \(repoPath)\n", stderr)
        return 1
    }

    let isLarge = report.isLargeChange(maxModifiedFiles: maxFiles, maxReferencingFiles: maxRefs)
    let splitBuckets: [SplitSliceBucket]
    if planSplit || isLarge {
        let label = explicitWork ?? report.workSlice.primaryWorkTag?.workName ?? ApprovalSlicePolicy.defaultWorkName
        splitBuckets = ApprovalSlicePolicy.suggestSplitPlan(
            modifiedFiles: report.modifiedFiles,
            impacts: report.impacts,
            workName: label,
            maxFilesPerSlice: maxFiles
        )
    } else {
        splitBuckets = []
    }

    if args.flags.contains("--json") {
        struct BlastDTO: Encodable {
            let repo_root: String
            let scope: String
            let base_ref: String
            let head_ref: String
            let summary: String
            let button_badge: String
            let work_tag: String?
            let distinct_work_names: [String]
            let budget_guidance: String?
            let large_change: Bool
            let max_modified_files: Int
            let max_referencing_files: Int
            let human_modified_files: [String]
            let generated_modified_files: [String]
            let modified_files: [String]
            let modified_symbols: [String]
            let referencing_files: [String]
            let impacts: [BlastRadiusFileImpact]
            let commits: [SliceCommitInfo]
            let suggested_splits: [SplitSliceBucket]
            let truncated: Bool
        }
        let dto = BlastDTO(
            repo_root: report.repoRoot,
            scope: report.scopeLabel,
            base_ref: report.baseRef,
            head_ref: report.headRef,
            summary: report.summaryLine,
            button_badge: report.buttonBadge,
            work_tag: report.workTagBadge,
            distinct_work_names: report.workSlice.distinctWorkNames,
            budget_guidance: report.workSlice.budgetGuidance,
            large_change: isLarge,
            max_modified_files: maxFiles,
            max_referencing_files: maxRefs,
            human_modified_files: report.workSlice.humanModifiedFiles,
            generated_modified_files: report.workSlice.generatedModifiedFiles,
            modified_files: report.modifiedFiles,
            modified_symbols: report.modifiedSymbols,
            referencing_files: report.referencingFiles,
            impacts: report.impacts,
            commits: report.workSlice.commits,
            suggested_splits: splitBuckets,
            truncated: report.truncated
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(dto)
        print(String(decoding: data, as: UTF8.self))
    } else if report.isEmpty {
        print("수정된 추적 파일이 없습니다 (\(sanitizeTerminalText(repoPath))).")
    } else {
        print(sanitizeTerminalText(report.summaryLine))
        if isLarge {
            print("경고: 대규모 변경 임계치 초과 — 폭발 반경 3~5파일 압축 권장 (사람 수정 \(report.workSlice.humanModifiedFiles.count)/\(maxFiles), 생성물 \(report.workSlice.generatedModifiedFiles.count)개, 1-depth 참조 \(report.referencingFiles.count)/\(maxRefs))")
        }
        if let guidance = report.workSlice.budgetGuidance {
            print("안내: \(sanitizeTerminalText(guidance))")
        }
        if !report.workSlice.commits.isEmpty {
            print("커밋 목록 (\(report.workSlice.commits.count)건 · 전수 표시):")
            for c in report.workSlice.commits {
                let tagPart = c.workTag.map { "\($0.badgeLabel) " } ?? ""
                let budgetMark = c.exceedsBudget ? " [상한초과]" : ""
                print("  \(c.shortSHA) \(sanitizeTerminalText(tagPart))\(sanitizeTerminalText(c.subject)) (\(c.humanFileCount)파일\(budgetMark))")
            }
        }
        for impact in report.impacts {
            let isGen = ApprovalSlicePolicy.isGeneratedPath(impact.modifiedFile)
            let marker = isGen ? "G" : impact.changeKind.rawValue
            let syms = impact.modifiedSymbols.isEmpty ? (isGen ? " [generated]" : "") : " [\(impact.modifiedSymbols.joined(separator: ", "))]"
            let renameNote = impact.oldPath.map { " ← \($0)" } ?? ""
            print(sanitizeTerminalText("\(marker) \(impact.modifiedFile)\(syms)\(renameNote)"))
            if impact.references.isEmpty {
                print("  ↳ 1-depth 참조 파일 없음")
            } else {
                for ref in impact.references {
                    let matched = ref.matchedSymbols.isEmpty ? "" : " (\(ref.matchedSymbols.joined(separator: ", ")))"
                    print(sanitizeTerminalText("  ↳ \(ref.file)\(matched)"))
                }
            }
        }
        if !splitBuckets.isEmpty {
            print("")
            print("3~5파일 분할 승인 계획 (\(splitBuckets.count)개 슬라이스 · 전수 파일 포함):")
            for bucket in splitBuckets {
                print("  \(sanitizeTerminalText(bucket.suggestedCommitSubject))")
                for f in bucket.files {
                    print("    - \(sanitizeTerminalText(f))")
                }
            }
        }
    }

    if args.flags.contains("--fail-on-large") && isLarge {
        return 3
    }
    return 0
}

private func handleDiff(args: CLIArgs) throws -> Int32 {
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
    case let .failure(err):
        fputs("오류: \(err.message)\n", stderr)
        return 2
    }
    let modeStr = args.options["--viewer"] ?? FileViewerMode.builtinDiff.rawValue
    guard let viewerMode = FileViewerMode(rawValue: modeStr) else {
        fputs("오류: 지원하지 않는 --viewer 값입니다: \(modeStr) (builtin | vscode | iterm-nvim | system)\n", stderr)
        return 2
    }

    let repoPath = args.options["--repo"] ?? FileManager.default.currentDirectoryPath
    let isRef = args.flags.contains("--ref")

    let repoRoot: String
    let baseRef: String
    let headRef: String
    let oldRelativePath: String?
    let matchedSymbols: [String]
    let knownChanged: Bool

    if isRef {
        let report = BlastRadiusAnalyzer.analyze(workingDirectory: repoPath, scope: scope)
        guard !report.repoRoot.isEmpty else {
            fputs("오류: 유효한 Git 저장소가 아닙니다: \(repoPath)\n", stderr)
            return 1
        }
        repoRoot = report.repoRoot
        baseRef = report.baseRef
        headRef = report.headRef
        oldRelativePath = nil
        var syms: Set<String> = []
        for impact in report.impacts {
            for ref in impact.references where ref.file == relativePath {
                syms.formUnion(ref.matchedSymbols)
            }
        }
        matchedSymbols = Array(syms).sorted()
        knownChanged = true
    } else {
        guard let resolved = BlastRadiusAnalyzer.resolveScope(workingDirectory: repoPath, scope: scope) else {
            fputs("오류: 유효한 Git 저장소가 아닙니다: \(repoPath)\n", stderr)
            return 1
        }
        repoRoot = resolved.repoRoot
        baseRef = resolved.baseRef
        headRef = resolved.headRef
        oldRelativePath = resolved.renameOldPaths[relativePath]
        matchedSymbols = []
        knownChanged = resolved.changeKinds[relativePath] != nil
    }

    if viewerMode == .builtinDiff {
        let preview = DiffViewerLauncher.buildPreview(
            repoRoot: repoRoot,
            relativePath: relativePath,
            oldRelativePath: oldRelativePath,
            baseRef: baseRef,
            headRef: headRef,
            isReferenceOnly: isRef,
            matchedSymbols: matchedSymbols
        )
        if let err = preview.errorMessage {
            fputs("오류: \(err)\n", stderr)
            return 1
        }
        if !isRef && preview.contentKind == .emptyNoChanges && !knownChanged {
            let diskPath = URL(fileURLWithPath: repoRoot).appendingPathComponent(relativePath).path
            if !FileManager.default.fileExists(atPath: diskPath) {
                fputs("오류: 대상 파일을 찾을 수 없습니다: \(relativePath)\n", stderr)
                return 1
            }
        }
        print(preview.diffText)
        return 0
    }

    let matchedLine = isRef
        ? DiffViewerLauncher.firstMatchedLine(
            repoRoot: repoRoot,
            relativePath: relativePath,
            headRef: headRef,
            matchedSymbols: matchedSymbols
        )
        : nil

    let result = DiffViewerLauncher.launchExternal(
        mode: viewerMode,
        repoRoot: repoRoot,
        relativePath: relativePath,
        oldRelativePath: oldRelativePath,
        baseRef: baseRef,
        headRef: headRef,
        isReferenceOnly: isRef,
        matchedLine: matchedLine
    )
    switch result {
    case let .success(summary):
        print("뷰어 열기 완료: \(sanitizeTerminalText(summary))")
        return 0
    case let .failure(err):
        fputs("오류: \(err.localizedDescription)\n", stderr)
        return 1
    }
}

private func runCLI() -> Int32 {
    let rawArgs = Array(CommandLine.arguments.dropFirst())
    let args: CLIArgs
    switch parseArgs(rawArgs) {
    case let .success(parsed):
        args = parsed
    case let .failure(parseError):
        fputs("오류: \(parseError.message)\n", stderr)
        return 2
    }

    if args.flags.contains("-h") || args.flags.contains("--help") || args.command == "help" {
        printHelp()
        return 0
    }
    if args.command == "version" {
        print("enclave-ssh-queue \(appVersion)")
        return 0
    }

    let (dataDir, socketURL) = resolvePaths(args)

    do {
        switch args.command {
        case "serve":
            let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
            let openWindow = args.flags.contains("--open-window")
            MainActor.assumeIsolated {
                MenuBarAgentRunner.run(keyStore: store, socketURL: socketURL, openOnStart: openWindow)
            }
            return 0

        case "autostart":
            return try handleAutostart(args: args, socketURL: socketURL)

        case "ssh-gate":
            return handleSSHGate(sshArgs: args.positional, defaultGateURL: PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: socketURL))

        case "gate":
            return try handleGateConfig(args: args, gateURL: PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: socketURL))

        case "blast":
            return try handleBlast(args: args)

        case "diff":
            return try handleDiff(args: args)

        case "identity":
            return try handleIdentity(args: args, dataDir: dataDir, socketURL: socketURL)

        case "keygen":
            guard let name = args.options["--name"], !name.isEmpty else {
                fputs("오류: keygen에는 --name <키이름> 옵션이 필요합니다.\n", stderr)
                return 2
            }
            let policy: KeyApprovalPolicy
            if let policyStr = args.options["--policy"] {
                guard let parsed = KeyApprovalPolicy(rawValue: policyStr) else {
                    fputs("오류: 지원하지 않는 --policy 값입니다: \(policyStr) (toggle-click | auto-sign | biometry-timed)\n", stderr)
                    return 2
                }
                policy = parsed
            } else if args.flags.contains("--no-biometry") {
                policy = .autoSign
            } else {
                policy = .toggleClick
            }
            let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
            let created = try store.createKey(name: name, approvalPolicy: policy)
            print(created.publicKeyOpenSSH)
            fputs("생성 완료: \(created.name) (\(created.fingerprint)) · 정책: \(policy.rawValue) (\(policy.displayBadge))\n", stderr)
            return 0

        case "keys":
            let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
            let items = store.listKeys()
            if args.flags.contains("--json") {
                struct KeyDTO: Encodable {
                    let id: String
                    let name: String
                    let fingerprint: String
                    let approval_policy: String
                    let public_key_openssh: String
                }
                let dto = items.map {
                    KeyDTO(
                        id: $0.id.uuidString,
                        name: $0.name,
                        fingerprint: $0.fingerprint,
                        approval_policy: $0.approvalPolicy.rawValue,
                        public_key_openssh: $0.publicKeyOpenSSH
                    )
                }
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let data = try encoder.encode(dto)
                print(String(decoding: data, as: UTF8.self))
            } else if items.isEmpty {
                print("등록된 키가 없습니다. 'enclave-ssh-queue keygen --name github-auth'로 생성하세요.")
            } else {
                for key in items {
                    print("\(key.name)\t\(key.approvalPolicy.rawValue)\t\(key.fingerprint)")
                }
            }
            return 0

        case "outbox":
            let limit = args.options["--limit"].flatMap(Int.init) ?? 20
            let pendingOnly = args.flags.contains("--pending")
            let dbURL = OutboxStore.defaultDatabaseURL(baseDirectory: dataDir)
            let outbox = try OutboxStore(databasePath: dbURL.path)
            let records = pendingOnly
                ? try outbox.fetchPending(limit: limit)
                : try outbox.fetchRecentAll(limit: limit)
            if args.flags.contains("--json") {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                encoder.dateEncodingStrategy = .iso8601
                let data = try encoder.encode(records)
                print(String(decoding: data, as: UTF8.self))
            } else if records.isEmpty {
                print(pendingOnly ? "대기 중인 승인 요청이 없습니다." : "아웃박스 기록이 비어 있습니다 (\(dbURL.path)).")
            } else {
                let fmt = ISO8601DateFormatter()
                for rec in records {
                    let ts = fmt.string(from: rec.updatedAt)
                    let reason = !rec.reasonSummary.isEmpty
                        ? rec.reasonSummary
                        : (rec.commandSummary.isEmpty ? rec.summaryTitle : rec.commandSummary)
                    let linkPart = rec.contextLinkURL.isEmpty ? "" : "\t\(rec.contextLinkURL)"
                    let blastPart = rec.blastRadiusSummary.isEmpty ? "" : "\t[\(rec.blastRadiusSummary)]"
                    print("\(ts)\t\(rec.status.rawValue)\t\(rec.keyName)\t\(rec.sessionID)\t\(rec.terminalWindow)\t\(reason)\(blastPart)\(linkPart)")
                }
            }
            return 0

        case "export-pub":
            guard let name = args.positional.first else {
                fputs("오류: 공개키를 출력할 키 이름을 지정하세요.\n", stderr)
                return 2
            }
            let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
            guard let matched = store.listKeys().first(where: { $0.name == name }) else {
                fputs("오류: 키를 찾을 수 없습니다: \(name)\n", stderr)
                return 1
            }
            print(matched.publicKeyOpenSSH)
            return 0

        case "delete-key":
            guard let target = args.positional.first else {
                fputs("오류: 삭제할 키 이름 또는 UUID를 지정하세요.\n", stderr)
                return 2
            }
            let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
            let removed = try store.deleteKey(nameOrID: target)
            print("삭제 완료: \(removed.name) (\(removed.fingerprint))")
            return 0

        case "status":
            let probe = probeAgentSocket(socketPath: socketURL.path)
            let gateURL = PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: socketURL)
            let gateRunning = PreConnectGateClient.isGateListening(socketPath: gateURL.path)
            let configuredGate = readGitCoreSSHCommand()
            if args.flags.contains("--json") {
                struct StatusDTO: Encodable {
                    let running: Bool
                    let socket_path: String
                    let identity_count: Int
                    let gate_running: Bool
                    let gate_socket_path: String
                    let git_core_ssh_command: String
                    let error: String?
                }
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
                let data = try encoder.encode(
                    StatusDTO(
                        running: probe.running,
                        socket_path: socketURL.path,
                        identity_count: probe.identityCount,
                        gate_running: gateRunning,
                        gate_socket_path: gateURL.path,
                        git_core_ssh_command: configuredGate,
                        error: probe.error
                    )
                )
                print(String(decoding: data, as: UTF8.self))
            } else if probe.running {
                let gateState = gateRunning ? "실행 중" : "중지됨"
                print("실행 중: \(socketURL.path) (노출 공개키 \(probe.identityCount)개 · 사전 게이트: \(gateState))")
            } else {
                print("중지됨: \(socketURL.path)")
            }
            return probe.running ? 0 : 1

        case "ssh-config":
            let keyName = args.options["--name"] ?? "github-auth"
            print("""
            # enclave-ssh-queue (Secure Enclave + Touch ID 토글 + 클릭 승인 아웃박스)
            Host github.com
              HostName github.com
              User git
              IdentityAgent "\(socketURL.path)"
              IdentityFile ~/.ssh/enclave_ssh_queue_\(keyName).pub
              IdentitiesOnly yes
            """)
            return 0

        default:
            fputs("오류: 알 수 없는 서브커맨드입니다: \(args.command) (--help 참조)\n", stderr)
            return 2
        }
    } catch {
        fputs("오류: \(error.localizedDescription)\n", stderr)
        return 1
    }
}

exit(runCLI())
