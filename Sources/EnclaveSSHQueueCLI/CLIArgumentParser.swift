// ---
// title: CLIArgumentParser
// description: enclave-ssh-queue 명령줄 인자 파서·도움말·경로 해석·터미널 이스케이프 필터
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] main.swift에 섞여 있던 CLI 도움말, 옵션 파싱, 경로 해석, ANSI 이스케이프 제거 유틸리티를
//   서브커맨드 실행 로직과 분리해 진입점 가독성을 높인다.
// [동작] POSIX/GNU 스타일 옵션(--key=val, --key val, --, ssh-gate 원문 전달)을 파싱하고 제어 문자를 필터링한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift의 CLI 계약 테스트와 cli-audit으로 검증한다.
// [한계] 신규 서브커맨드 옵션을 추가할 때 valueOptions/boolFlags 집합을 함께 갱신해야 한다.

import EnclaveSSHQueueCore
import Foundation

internal let appVersion = "0.6.0"

internal struct CLIParseError: Error {
    let message: String
}

internal struct CLIArgs {
    let command: String
    let positional: [String]
    let options: [String: String]
    let flags: Set<String>
}

internal func printHelp() {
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
      diff         특정 수정/참조 파일의 불변 Git Diff를 P4Merge 또는 표준출력(--stdout)으로 확인합니다.
      identity     사람·기계(AI) GitHub 인증·서명 키 세트 전 생애주기를 선언적으로 관리합니다.
      keygen       Apple Secure Enclave P-256 키를 생성하고 OpenSSH 공개키를 출력합니다.
      keys         관리 중인 Secure Enclave 키 목록과 승인 정책을 출력합니다.
      rename-key   하드웨어 개인키와 지문을 유지한 채 기존 키의 표시 이름만 변경합니다.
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
      --open-window                  시작 직후 메뉴바 아웃박스 팝오버를 자동으로 엽니다.
      --audit-retention-days <일수>  만료 완료 감사 로그 주기 자동 정리 보존 일수 (기본: 90, 0 = 자동 삭제 비활성화)

    autostart 사용법:
      enclave-ssh-queue autostart install    로그인 시 자동 실행(KeepAlive) 등록 및 즉시 기동
      enclave-ssh-queue autostart uninstall  자동 실행 해제 및 중지
      enclave-ssh-queue autostart status     LaunchAgent 등록 및 실행 상태 확인

    gate 사용법 (GitHub 120초 유휴 만료 원천 차단):
      enclave-ssh-queue gate install         git config --global core.sshCommand에 ssh-gate 자동 등록
      enclave-ssh-queue gate uninstall       git config --global --unset core.sshCommand 해제
      enclave-ssh-queue gate status          gate.sock 실행 여부 및 core.sshCommand 설정 상태 확인

    blast 사용법 (3~5파일 압축 영향 범위 사전 점검 및 [업무이름] 분할 계획):
      enclave-ssh-queue blast [--repo <경로>] [--staged | --unpushed | --head] [--depth 1|2] [--max-files N] [--max-refs M] [--work <업무이름>] [--plan-split] [--fail-on-large] [--json]
      (기본 상한: --depth 1, --max-files 5, --max-refs 15 · --fail-on-large 초과 시 종료 코드 3 · 기본 범위: 미푸시→브랜치→최신 커밋)

    diff 사용법 (승인 대상 파일의 불변 Git Diff를 P4Merge로 열기):
      enclave-ssh-queue diff <상대경로> [--repo <경로>] [--staged | --unpushed | --head] [--viewer p4merge] [--ref] [--stdout]
      (외부 Diff 뷰어: P4Merge 전용 · --stdout 지정 시 불변 unified Diff를 표준출력으로 인쇄)

    identity 사용법:
      enclave-ssh-queue identity init [--agents a,b] [--human-signing-policy toggle-click|biometry-timed] [--human-signers-file <경로>] [--force]
      enclave-ssh-queue identity apply [--dry-run] [--register-github]
      enclave-ssh-queue identity verify [--json]
      enclave-ssh-queue identity status [--json]
      (--config <경로>로 기본 ~/.config/enclave-ssh-queue/identities.json 위치 변경 가능)

    keygen 옵션:
      --name <이름>        키 이름 (필수, 예: human-auth-github, human-sign-git, ai-sign-antigravity)
      --policy <정책>      승인 정책: toggle-click (기본, 사람 키) | auto-sign (AI 키) | biometry-timed (5분 하드웨어 제한)
      --no-biometry        --policy auto-sign 별칭

    rename-key 옵션:
      --from <기존이름>    이름을 바꿀 기존 키 이름 또는 UUID
      --to <새이름>        새 키 이름 (예: human-auth-github, human-sign-git, ai-sign-antigravity)

    outbox 사용법 및 옵션:
      enclave-ssh-queue outbox [--limit <개수> | --all | --date <YYYY-MM-DD>] [--pending] [--json]
      enclave-ssh-queue outbox prune (--older-than-days <일수> | --all-completed) [--json]
      --limit <개수>            조회할 최근 레코드 개수 (기본: 20)
      --all                     누적된 완료 감사 기록 전체 조회 (100건 상한 없음)
      --date <YYYY-MM-DD>       지정한 날짜(로컬 기준 하루 단위)의 완료 감사 기록 전체 조회
      --pending                 현재 승인 대기(ENQUEUED/SIGNING) 중인 요청만 한줄 사유·링크와 함께 출력
      --older-than-days <일수>  지정 일수보다 오래된 완료 감사 기록 삭제 (진행 중인 대기 요청 보호)
      --all-completed           누적된 완료 감사 기록 전체 삭제 (진행 중인 대기 요청 보호)
    """
    print(text)
}

internal func parseArgs(_ rawArgs: [String]) -> Result<CLIArgs, CLIParseError> {
    let filteredArgs = rawArgs.filter { !$0.hasPrefix("-psn_") }
    if filteredArgs.isEmpty {
        let defaultCommand = Bundle.main.bundleURL.pathExtension == "app" ? "serve" : "help"
        return .success(CLIArgs(command: defaultCommand, positional: [], options: [:], flags: []))
    }
    let firstToken = filteredArgs[0]
    if firstToken == "-h" || firstToken == "--help" {
        return .success(CLIArgs(command: "help", positional: [], options: [:], flags: []))
    }
    if firstToken == "-V" || firstToken == "--version" {
        return .success(CLIArgs(command: "version", positional: [], options: [:], flags: []))
    }
    if firstToken == "ssh-gate" {
        return .success(CLIArgs(command: "ssh-gate", positional: Array(filteredArgs.dropFirst()), options: [:], flags: []))
    }
    if firstToken.hasPrefix("-") {
        return .failure(CLIParseError(message: "알 수 없는 옵션입니다: \(firstToken) (--help 참조)"))
    }
    return parseSubcommandOptions(command: firstToken, tokens: Array(filteredArgs.dropFirst()))
}

private func parseSubcommandOptions(command: String, tokens: [String]) -> Result<CLIArgs, CLIParseError> {
    let valueOptions: Set<String> = [
        "--data-dir", "--socket", "--name", "--policy", "--limit",
        "--config", "--agents", "--human-signing-policy", "--human-signers-file",
        "--repo", "--max-files", "--max-refs", "--depth", "--work", "--viewer",
        "--from", "--to", "--audit-retention-days", "--date", "--older-than-days",
    ]
    let boolFlags: Set<String> = [
        "--json", "--no-biometry", "--open-window", "--pending",
        "--dry-run", "--force", "--register-github", "-h", "--help",
        "--staged", "--unpushed", "--head", "--fail-on-large",
        "--plan-split", "--ref", "--stdout", "--all", "--all-completed",
    ]

    var positional: [String] = []
    var options: [String: String] = [:]
    var flags: Set<String> = []
    var index = 0
    var isAfterEndOfOptions = false

    while index < tokens.count {
        let token = tokens[index]
        if isAfterEndOfOptions {
            positional.append(token)
            index += 1
            continue
        }
        if token == "--" {
            isAfterEndOfOptions = true
            index += 1
            continue
        }
        if token.hasPrefix("--"), let equalsIndex = token.firstIndex(of: "=") {
            let key = String(token[..<equalsIndex])
            let value = String(token[token.index(after: equalsIndex)...])
            guard valueOptions.contains(key) else {
                return .failure(CLIParseError(message: "알 수 없는 옵션입니다: \(key) (--help 참조)"))
            }
            options[key] = value
            index += 1
            continue
        }
        if valueOptions.contains(token) {
            guard index + 1 < tokens.count else {
                return .failure(CLIParseError(message: "옵션 \(token)에 값이 필요합니다."))
            }
            let nextValue = tokens[index + 1]
            if valueOptions.contains(nextValue) || boolFlags.contains(nextValue) || nextValue == "--" {
                return .failure(CLIParseError(message: "옵션 \(token)에 값이 필요합니다 (다음 토큰이 옵션 '\(nextValue)'입니다)."))
            }
            options[token] = nextValue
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

    return .success(CLIArgs(command: command, positional: positional, options: options, flags: flags))
}

internal func resolvePaths(_ args: CLIArgs) -> (dataDir: URL, socketURL: URL) {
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

internal func sanitizeTerminalText(_ raw: String) -> String {
    var output = ""
    output.reserveCapacity(raw.count)
    let scalars = Array(raw.unicodeScalars)
    var index = 0
    while index < scalars.count {
        let scalar = scalars[index]
        if scalar.value == 0x1B {
            index = advancePastEscapeSequence(scalars: scalars, startIndex: index)
            continue
        }
        if (scalar.value < 0x20 && scalar.value != 0x09 && scalar.value != 0x0A) || scalar.value == 0x7F {
            index += 1
            continue
        }
        output.unicodeScalars.append(scalar)
        index += 1
    }
    return output
}

private func advancePastEscapeSequence(scalars: [Unicode.Scalar], startIndex: Int) -> Int {
    var index = startIndex + 1
    guard index < scalars.count, scalars[index].value == 0x5B else {
        return index
    }
    index += 1
    while index < scalars.count && !(scalars[index].value >= 0x40 && scalars[index].value <= 0x7E) {
        index += 1
    }
    return index < scalars.count ? index + 1 : index
}
