// ---
// title: main
// description: enclave-ssh-queue 명령줄 인터페이스 진입점 및 키·아웃박스·상태·설정 서브커맨드 디스패처
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-24'
// ---
// [왜] GUI 메뉴바 데몬 실행(serve), Secure Enclave 키 정책별 생성(toggle-click/auto-sign), 영속 아웃박스 조회(outbox),
//   상태 점검과 설정 출력을 표준 POSIX/GNU CLI 계약(--help, --version, --json)으로 단일 바이너리에서 제공해야 한다.
// [동작] CLIArgumentParser로 인자를 파싱해 각 서브커맨드 핸들러로 디스패치하고 종료 코드를 반환한다.
// [확인] cli-audit --strict 검사, --help/--version 및 Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift로 검증한다.
// [한계] keygen은 Apple Secure Enclave 하드웨어가 활성화된 호스트 macOS 환경에서만 성공한다.

import AppKit
import Darwin
import EnclaveSSHQueueCore
import Foundation

private struct KeyDTO: Encodable {
    let id: String
    let name: String
    let fingerprint: String
    let approval_policy: String
    let public_key_openssh: String
}

private struct StatusDTO: Encodable {
    let running: Bool
    let socket_path: String
    let identity_count: Int
    let gate_running: Bool
    let gate_socket_path: String
    let git_core_ssh_command: String
    let error: String?
}

private func handleKeygen(args: CLIArgs, dataDir: URL) throws -> Int32 {
    guard let keyName = args.options["--name"], !keyName.isEmpty else {
        fputs("오류: keygen에는 --name <키이름> 옵션이 필요합니다.\n", stderr)
        return 2
    }
    let policy: KeyApprovalPolicy
    if let policyString = args.options["--policy"] {
        guard let parsed = KeyApprovalPolicy(rawValue: policyString) else {
            fputs("오류: 지원하지 않는 --policy 값입니다: \(policyString) (toggle-click | auto-sign | biometry-timed)\n", stderr)
            return 2
        }
        policy = parsed
    } else if args.flags.contains("--no-biometry") {
        policy = .autoSign
    } else {
        policy = .toggleClick
    }

    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let created = try store.createKey(name: keyName, approvalPolicy: policy)
    print(created.publicKeyOpenSSH)
    fputs("생성 완료: \(created.name) (\(created.fingerprint)) · 정책: \(policy.rawValue) (\(policy.displayBadge))\n", stderr)
    return 0
}

private func handleKeys(args: CLIArgs, dataDir: URL) throws -> Int32 {
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let keys = store.listKeys()
    if args.flags.contains("--json") {
        let dtoList = keys.map {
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
        let data = try encoder.encode(dtoList)
        print(String(decoding: data, as: UTF8.self))
        return 0
    }
    if keys.isEmpty {
        print("등록된 키가 없습니다. 'enclave-ssh-queue keygen --name human-auth-github'로 생성하세요.")
        return 0
    }
    for key in keys {
        print("\(key.name)\t\(key.approvalPolicy.rawValue)\t\(key.fingerprint)")
    }
    return 0
}

private struct OutboxPruneResultDTO: Encodable {
    let mode: String
    let older_than_days: Int?
    let deleted_count: Int
    let remaining_completed_count: Int
}

private func handleOutboxPrune(args: CLIArgs, outbox: OutboxStore) throws -> Int32 {
    let isDeleteAll = args.flags.contains("--all-completed")
    let olderThanDaysText = args.options["--older-than-days"]
    if isDeleteAll && olderThanDaysText != nil {
        fputs("오류: --all-completed와 --older-than-days는 함께 지정할 수 없습니다.\n", stderr)
        return 2
    }
    guard isDeleteAll || olderThanDaysText != nil else {
        fputs("오류: outbox prune에는 --older-than-days <일수> 또는 --all-completed 옵션이 필요합니다.\n", stderr)
        return 2
    }

    let deletedCount: Int
    let modeLabel: String
    let resolvedDays: Int?

    if isDeleteAll {
        deletedCount = try outbox.deleteAllCompleted()
        modeLabel = "all-completed"
        resolvedDays = nil
    } else {
        guard let rawDays = olderThanDaysText, let days = Int(rawDays), days >= 1 else {
            fputs("오류: --older-than-days는 1 이상의 정수 일수여야 합니다: \(olderThanDaysText ?? "")\n", stderr)
            return 2
        }
        let cutoffDate = Date().addingTimeInterval(-TimeInterval(days) * 86_400)
        deletedCount = try outbox.pruneCompleted(olderThan: cutoffDate)
        modeLabel = "older-than-days"
        resolvedDays = days
    }

    let remainingCount = try outbox.countCompleted()
    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let payload = OutboxPruneResultDTO(
            mode: modeLabel,
            older_than_days: resolvedDays,
            deleted_count: deletedCount,
            remaining_completed_count: remainingCount
        )
        let data = try encoder.encode(payload)
        print(String(decoding: data, as: UTF8.self))
        return 0
    }

    if let resolvedDays {
        print("감사 기록 정리 완료: \(resolvedDays)일 이전 \(deletedCount)건 삭제 (남은 누적 기록 \(remainingCount)건)")
    } else {
        print("감사 기록 전체 삭제 완료: \(deletedCount)건 삭제 (남은 누적 기록 \(remainingCount)건)")
    }
    return 0
}

private func handleOutbox(args: CLIArgs, dataDir: URL) throws -> Int32 {
    let dbURL = OutboxStore.defaultDatabaseURL(baseDirectory: dataDir)
    let outbox = try OutboxStore(databasePath: dbURL.path)

    if let subcommand = args.positional.first {
        if subcommand == "prune" {
            return try handleOutboxPrune(args: args, outbox: outbox)
        }
        fputs("오류: 알 수 없는 outbox 하위 명령입니다: \(subcommand) (prune 지원)\n", stderr)
        return 2
    }

    let isPendingOnly = args.flags.contains("--pending")
    let isAllCompleted = args.flags.contains("--all")
    let dateOption = args.options["--date"]
    let records: [OutboxRecord]

    if isPendingOnly {
        let limit = args.options["--limit"].flatMap(Int.init) ?? 20
        records = try outbox.fetchPending(limit: limit)
    } else if let dateOption {
        guard let targetDay = AuditLogCalendarWindow.parseLocalDay(dateOption) else {
            fputs("오류: --date 형식은 YYYY-MM-DD 여야 합니다: \(dateOption)\n", stderr)
            return 2
        }
        let dayWindow = AuditLogCalendarWindow.dayBounds(containing: targetDay)
        records = try outbox.fetchCompleted(from: dayWindow.startInclusive, to: dayWindow.endExclusive)
    } else if isAllCompleted {
        records = try outbox.fetchAllCompleted()
    } else {
        let limit = args.options["--limit"].flatMap(Int.init) ?? 20
        records = try outbox.fetchRecentAll(limit: limit)
    }

    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(records)
        print(String(decoding: data, as: UTF8.self))
        return 0
    }
    if records.isEmpty {
        print(isPendingOnly ? "대기 중인 승인 요청이 없습니다." : "아웃박스 기록이 비어 있습니다 (\(dbURL.path)).")
        return 0
    }

    let formatter = ISO8601DateFormatter()
    for record in records {
        let timestamp = formatter.string(from: record.updatedAt)
        let reason = !record.reasonSummary.isEmpty
            ? record.reasonSummary
            : (record.commandSummary.isEmpty ? record.summaryTitle : record.commandSummary)
        let linkPart = record.contextLinkURL.isEmpty ? "" : "\t\(record.contextLinkURL)"
        let blastPart = record.blastRadiusSummary.isEmpty ? "" : "\t[\(record.blastRadiusSummary)]"
        print("\(timestamp)\t\(record.status.rawValue)\t\(record.keyName)\t\(record.sessionID)\t\(record.terminalWindow)\t\(reason)\(blastPart)\(linkPart)")
    }
    return 0
}

private func handleExportPub(args: CLIArgs, dataDir: URL) throws -> Int32 {
    guard let keyName = args.positional.first else {
        fputs("오류: 공개키를 출력할 키 이름을 지정하세요.\n", stderr)
        return 2
    }
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    guard let matched = store.listKeys().first(where: { $0.name == keyName }) else {
        fputs("오류: 키를 찾을 수 없습니다: \(keyName)\n", stderr)
        return 1
    }
    print(matched.publicKeyOpenSSH)
    return 0
}

private func handleRenameKey(args: CLIArgs, dataDir: URL) throws -> Int32 {
    let sourceIdentifier = args.options["--from"] ?? (args.positional.count >= 1 ? args.positional[0] : "")
    let targetName = args.options["--to"] ?? (args.positional.count >= 2 ? args.positional[1] : "")
    guard !sourceIdentifier.isEmpty, !targetName.isEmpty else {
        fputs("오류: rename-key에는 --from <기존이름> --to <새이름> 옵션(또는 위치 인자 2개)이 필요합니다.\n", stderr)
        return 2
    }
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let updated = try store.renameKey(nameOrID: sourceIdentifier, to: targetName)
    print("이름 변경 완료: \(sourceIdentifier) → \(updated.name) (\(updated.fingerprint))")
    return 0
}

private func handleDeleteKey(args: CLIArgs, dataDir: URL) throws -> Int32 {
    guard let target = args.positional.first else {
        fputs("오류: 삭제할 키 이름 또는 UUID를 지정하세요.\n", stderr)
        return 2
    }
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let removed = try store.deleteKey(nameOrID: target)
    print("삭제 완료: \(removed.name) (\(removed.fingerprint))")
    return 0
}

private func handleStatus(args: CLIArgs, socketURL: URL) throws -> Int32 {
    let probe = probeAgentSocket(socketPath: socketURL.path)
    let gateURL = PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: socketURL)
    let isGateRunning = PreConnectGateClient.isGateListening(socketPath: gateURL.path)
    let configuredGate = readGitCoreSSHCommand()
    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(
            StatusDTO(
                running: probe.running,
                socket_path: socketURL.path,
                identity_count: probe.identityCount,
                gate_running: isGateRunning,
                gate_socket_path: gateURL.path,
                git_core_ssh_command: configuredGate,
                error: probe.error
            )
        )
        print(String(decoding: data, as: UTF8.self))
    } else if probe.running {
        let gateState = isGateRunning ? "실행 중" : "중지됨"
        print("실행 중: \(socketURL.path) (노출 공개키 \(probe.identityCount)개 · 사전 게이트: \(gateState))")
    } else {
        print("중지됨: \(socketURL.path)")
    }
    return probe.running ? 0 : 1
}

private func handleSSHConfig(args: CLIArgs, socketURL: URL) -> Int32 {
    let keyName = args.options["--name"] ?? "github_auth"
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
    let gateURL = PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: socketURL)

    do {
        switch args.command {
        case "serve":
            let retentionDays: Int
            switch AuditLogCalendarWindow.resolveRetentionDays(cliOption: args.options["--audit-retention-days"]) {
            case let .success(parsedDays):
                retentionDays = parsedDays
            case let .failure(parseError):
                fputs("오류: \(parseError.localizedDescription)\n", stderr)
                return 2
            }
            let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
            let openWindow = args.flags.contains("--open-window")
            MainActor.assumeIsolated {
                MenuBarAgentRunner.run(
                    keyStore: store,
                    socketURL: socketURL,
                    openOnStart: openWindow,
                    auditRetentionDays: retentionDays
                )
            }
            return 0
        case "autostart":
            return try handleAutostart(args: args, socketURL: socketURL)
        case "ssh-gate":
            return handleSSHGate(sshArgs: args.positional, defaultGateURL: gateURL)
        case "gate":
            return try handleGateConfig(args: args, gateURL: gateURL)
        case "blast":
            return try handleBlast(args: args)
        case "diff":
            return try handleDiff(args: args)
        case "identity":
            return try handleIdentity(args: args, dataDir: dataDir, socketURL: socketURL)
        case "keygen":
            return try handleKeygen(args: args, dataDir: dataDir)
        case "keys":
            return try handleKeys(args: args, dataDir: dataDir)
        case "rename-key":
            return try handleRenameKey(args: args, dataDir: dataDir)
        case "outbox":
            return try handleOutbox(args: args, dataDir: dataDir)
        case "export-pub":
            return try handleExportPub(args: args, dataDir: dataDir)
        case "delete-key":
            return try handleDeleteKey(args: args, dataDir: dataDir)
        case "status":
            return try handleStatus(args: args, socketURL: socketURL)
        case "ssh-config":
            return handleSSHConfig(args: args, socketURL: socketURL)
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
