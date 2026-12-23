// ---
// title: CLIIdentityCommands
// description: CLI 신원 프로파일 관리(identity init/apply/verify/status) 및 선택적 GitHub 키 등록 핸들러
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 사람·AI 신원 프로파일 CLI 서브커맨드와 선택적 GitHub 원격 키 등록 로직을 main.swift에서 분리해
//   IdentityManager 호출 경계를 간결하게 유지한다.
// [동작] identity init·apply·status·verify 서브커맨드의 인자 검증, JSON/텍스트 출력, gh ssh-key 등록을 수행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift 및 make smoke-host로 검증한다.
// [한계] --register-github 옵션은 로컬 호스트에 인증된 gh CLI가 설치되어 있어야 동작한다.

import EnclaveSSHQueueCore
import Foundation

internal func handleIdentity(args: CLIArgs, dataDir: URL, socketURL: URL) throws -> Int32 {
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
        return try handleIdentityInit(args: args, manager: manager)
    case "apply":
        return try handleIdentityApply(args: args, dataDir: dataDir, manager: manager)
    case "status":
        return try handleIdentityStatus(args: args, dataDir: dataDir, manager: manager)
    case "verify":
        return try handleIdentityVerify(args: args, dataDir: dataDir, manager: manager)
    default:
        fputs("오류: 알 수 없는 identity 명령입니다: \(action) (init | apply | verify | status)\n", stderr)
        return 2
    }
}

private func handleIdentityInit(args: CLIArgs, manager: IdentityManager) throws -> Int32 {
    let humanSigningPolicy: KeyApprovalPolicy
    if let rawPolicy = args.options["--human-signing-policy"] {
        guard let parsed = KeyApprovalPolicy(rawValue: rawPolicy), parsed != .autoSign else {
            fputs("오류: --human-signing-policy는 toggle-click 또는 biometry-timed만 허용됩니다.\n", stderr)
            return 2
        }
        humanSigningPolicy = parsed
    } else {
        humanSigningPolicy = .toggleClick
    }

    let agentNames: [String]
    if let rawAgents = args.options["--agents"] {
        agentNames = rawAgents.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }
    } else {
        agentNames = ["ai-sign-antigravity", "ai-sign-claude-code"]
    }

    let profile = IdentityProfile.defaultProfile(
        humanSigningPolicy: humanSigningPolicy,
        agentNames: agentNames,
        humanSignersPath: args.options["--human-signers-file"]
    )
    let savedURL = try manager.initProfile(profile, force: args.flags.contains("--force"))
    print("신원 프로파일 생성 완료: \(savedURL.path)")
    print("다음 단계: enclave-ssh-queue identity apply --dry-run")
    return 0
}

private func handleIdentityApply(args: CLIArgs, dataDir: URL, manager: IdentityManager) throws -> Int32 {
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let isDryRun = args.flags.contains("--dry-run")
    let report = try manager.apply(keyStore: store, dryRun: isDryRun)
    if !isDryRun && args.flags.contains("--register-github") {
        let profile = try manager.loadProfile()
        registerKeysOnGitHubIfMissing(profile: profile, manager: manager, keyStore: store)
    }

    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(report)
        print(String(decoding: data, as: UTF8.self))
        return 0
    }

    let prefix = isDryRun ? "[미리보기] " : ""
    let createdLabel = report.createdKeys.isEmpty ? "없음" : report.createdKeys.joined(separator: ", ")
    let existingLabel = report.existingKeys.isEmpty ? "없음" : report.existingKeys.joined(separator: ", ")
    print("\(prefix)신규 생성 키: \(createdLabel)")
    print("\(prefix)기존 유지 키: \(existingLabel)")
    print("\(prefix)갱신 파일 \(report.updatedFiles.count)건 · 변경 없음 \(report.unchangedFiles.count)건")
    for warning in report.warnings {
        fputs("경고: \(warning)\n", stderr)
    }
    return 0
}

private func handleIdentityStatus(args: CLIArgs, dataDir: URL, manager: IdentityManager) throws -> Int32 {
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let rows = try manager.status(keyStore: store)
    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(rows)
        print(String(decoding: data, as: UTF8.self))
        return 0
    }

    for row in rows {
        let stateLabel = (row.presentInStore && row.pubFileMatches && row.allowedSignersSynced) ? "OK" : "NEEDS_APPLY"
        print("\(stateLabel)\t\(row.name)\t\(row.role.rawValue)\t\(row.policy.rawValue)\t\(row.fingerprintSHA256 ?? "-")")
    }
    return 0
}

private func handleIdentityVerify(args: CLIArgs, dataDir: URL, manager: IdentityManager) throws -> Int32 {
    let store = try SecureEnclaveKeyStore(baseDirectory: dataDir)
    let report = try manager.verify(keyStore: store)
    if args.flags.contains("--json") {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(report)
        print(String(decoding: data, as: UTF8.self))
        return report.ok ? 0 : 1
    }

    for item in report.checks {
        print("[\(item.passed ? "PASS" : "FAIL")] \(item.check): \(item.detail)")
    }
    print(report.ok ? "결과: ALL PASS (\(report.checks.count)건)" : "결과: FAILED")
    return report.ok ? 0 : 1
}

private func registerKeysOnGitHubIfMissing(
    profile: IdentityProfile,
    manager: IdentityManager,
    keyStore: SecureEnclaveKeyStore
) {
    let ghPath = ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"].first {
        FileManager.default.isExecutableFile(atPath: $0)
    }
    guard let ghExecutable = ghPath else {
        fputs("경고: gh 명령을 찾을 수 없어 GitHub 자동 키 등록을 건너뜁니다.\n", stderr)
        return
    }

    let existingText = fetchRegisteredGitHubKeysText(ghExecutable: ghExecutable)
    let sshDirectory = manager.resolvePath(profile.sshDirectory)
    let metadataByName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })

    for spec in profile.identities {
        guard let metadata = metadataByName[spec.name] else { continue }
        let parts = metadata.publicKeyOpenSSH.split(separator: " ")
        let suffix = parts.count >= 2 ? String(parts[1].suffix(8)) : ""
        if !suffix.isEmpty && existingText.contains(suffix) {
            print("GitHub 이미 등록됨: \(spec.name)")
            continue
        }
        addSingleKeyToGitHub(ghExecutable: ghExecutable, spec: spec, sshDirectory: sshDirectory)
    }
}

private func fetchRegisteredGitHubKeysText(ghExecutable: String) -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: ghExecutable)
    process.arguments = ["ssh-key", "list"]
    let outputPipe = Pipe()
    process.standardOutput = outputPipe
    process.standardError = Pipe()
    guard (try? process.run()) != nil else { return "" }
    process.waitUntilExit()
    return String(decoding: outputPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
}

private func addSingleKeyToGitHub(ghExecutable: String, spec: IdentitySpec, sshDirectory: URL) {
    let pubPath = sshDirectory.appendingPathComponent(spec.publicKeyFilename).path
    let keyType = spec.role == .humanAuth ? "authentication" : "signing"
    let title = "\(spec.name) (enclave-ssh-queue)"
    let addProcess = Process()
    addProcess.executableURL = URL(fileURLWithPath: ghExecutable)
    addProcess.arguments = ["ssh-key", "add", pubPath, "--type", keyType, "--title", title]
    guard (try? addProcess.run()) != nil else { return }
    addProcess.waitUntilExit()
    if addProcess.terminationStatus == 0 {
        print("GitHub 키 등록 완료: \(spec.name) (\(keyType))")
    } else {
        fputs("경고: GitHub 키 등록 실패 (\(spec.name), exit \(addProcess.terminationStatus))\n", stderr)
    }
}
