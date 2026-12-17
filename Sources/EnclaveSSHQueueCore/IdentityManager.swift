// ---
// title: IdentityManager
// description: 사람·기계(AI 에이전트) GitHub 인증·커밋 서명 키 전 생애주기 선언적 관리 모듈(init·apply·verify·status)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-17'
// ---
// [왜] 사람 인증·서명 키와 인공지능 에이전트 서명 키의 생성·공개키 내보내기·allowed_signers·SSH 설정·검증이
//   외부 스크립트나 수동 절차에 흩어져 있어, 이를 enclave-ssh-queue 내부의 독립 모듈로 응집한다.
// [동작] 선언적 프로파일(identities.json)을 읽어 누락 키 생성, .pub 내보내기, 마커 블록 기반 비파괴
//   allowed_signers/ssh_config 갱신, human-signers 분리 검증(Fail-Closed)을 멱등적으로 수행한다.
// [확인] 임시 HOME 디렉터리 대상 단위·종단간 테스트(IdentityManagerTests)에서 바이트 멱등성·구 키 보존·권한 분리를 검증한다.
// [한계] 공개 저장소 경계를 지키기 위해 개인 계정명·이메일·사설 경로를 하드코딩하지 않으며, GitHub 원격 키 등록은 명시 플래그 시에만 수행한다.

import Foundation

public enum IdentityRole: String, Codable, Equatable, CaseIterable, Sendable {
    case humanAuth = "human-auth"
    case humanSigning = "human-signing"
    case agentSigning = "agent-signing"

    public var isHuman: Bool {
        self == .humanAuth || self == .humanSigning
    }

    public var isSigning: Bool {
        self == .humanSigning || self == .agentSigning
    }

    public var defaultPolicy: KeyApprovalPolicy {
        switch self {
        case .humanAuth, .humanSigning: return .toggleClick
        case .agentSigning: return .autoSign
        }
    }

    public var displayLabel: String {
        switch self {
        case .humanAuth: return "사람 원격 인증"
        case .humanSigning: return "사람 커밋·승인 서명"
        case .agentSigning: return "기계(AI) 커밋 서명"
        }
    }
}

public struct IdentitySpec: Codable, Equatable, Sendable {
    public let name: String
    public let role: IdentityRole
    public let policy: KeyApprovalPolicy
    public let principal: String?
    public let publicKeyFilename: String
    public let validDays: Int

    public init(
        name: String,
        role: IdentityRole,
        policy: KeyApprovalPolicy,
        principal: String?,
        publicKeyFilename: String,
        validDays: Int = 365
    ) {
        self.name = name
        self.role = role
        self.policy = policy
        self.principal = principal
        self.publicKeyFilename = publicKeyFilename
        self.validDays = validDays
    }
}

public struct IdentityProfile: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let sshHostAlias: String
    public let sshHostName: String
    public let sshUser: String
    public let sshDirectory: String
    public let allowedSignersPath: String
    public let sshConfigPath: String
    public let humanSignersPath: String?
    public let identities: [IdentitySpec]

    public init(
        schemaVersion: Int = 1,
        sshHostAlias: String = "github.com",
        sshHostName: String = "github.com",
        sshUser: String = "git",
        sshDirectory: String = "~/.ssh",
        allowedSignersPath: String = "~/.ssh/allowed_signers",
        sshConfigPath: String = "~/.ssh/config",
        humanSignersPath: String? = nil,
        identities: [IdentitySpec]
    ) {
        self.schemaVersion = schemaVersion
        self.sshHostAlias = sshHostAlias
        self.sshHostName = sshHostName
        self.sshUser = sshUser
        self.sshDirectory = sshDirectory
        self.allowedSignersPath = allowedSignersPath
        self.sshConfigPath = sshConfigPath
        self.humanSignersPath = humanSignersPath
        self.identities = identities
    }

    public static func defaultProfile(
        humanSigningPolicy: KeyApprovalPolicy = .toggleClick,
        agentNames: [String] = ["ai-antigravity", "ai-claude-code"],
        humanSignersPath: String? = nil
    ) -> IdentityProfile {
        var specs: [IdentitySpec] = [
            IdentitySpec(
                name: "github-auth",
                role: .humanAuth,
                policy: .toggleClick,
                principal: nil,
                publicKeyFilename: "enclave_ssh_queue_github_auth.pub",
                validDays: 365
            ),
            IdentitySpec(
                name: "git-signing",
                role: .humanSigning,
                policy: humanSigningPolicy,
                principal: "human",
                publicKeyFilename: "enclave_ssh_queue_git_signing.pub",
                validDays: 365
            ),
        ]
        for raw in agentNames {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let fileSafe = trimmed.replacingOccurrences(of: "-", with: "_")
            specs.append(
                IdentitySpec(
                    name: trimmed,
                    role: .agentSigning,
                    policy: .autoSign,
                    principal: trimmed,
                    publicKeyFilename: "enclave_ssh_queue_\(fileSafe).pub",
                    validDays: 365
                )
            )
        }
        return IdentityProfile(
            humanSignersPath: humanSignersPath,
            identities: specs
        )
    }
}

public enum IdentityManagerError: Error, LocalizedError, Sendable {
    case profileNotFound(String)
    case profileAlreadyExists(String)
    case invalidProfile(String)
    case policyMismatch(name: String, expected: KeyApprovalPolicy, actual: KeyApprovalPolicy)
    case ioFailure(String)

    public var errorDescription: String? {
        switch self {
        case let .profileNotFound(path):
            return "신원 프로파일을 찾을 수 없습니다: \(path) (먼저 'enclave-ssh-queue identity init' 실행)"
        case let .profileAlreadyExists(path):
            return "신원 프로파일이 이미 존재합니다: \(path) (덮어쓰려면 --force 사용)"
        case let .invalidProfile(detail):
            return "잘못된 신원 프로파일입니다: \(detail)"
        case let .policyMismatch(name, expected, actual):
            return "키 '\(name)' 정책 불일치: 프로파일=\(expected.rawValue), 실제 키=\(actual.rawValue)"
        case let .ioFailure(detail):
            return "신원 파일 처리 실패: \(detail)"
        }
    }
}

public struct IdentityApplyReport: Codable, Equatable, Sendable {
    public let dryRun: Bool
    public let createdKeys: [String]
    public let existingKeys: [String]
    public let exportedPubFiles: [String]
    public let updatedFiles: [String]
    public let unchangedFiles: [String]
    public let warnings: [String]
}

public struct IdentityCheckItem: Codable, Equatable, Sendable {
    public let check: String
    public let passed: Bool
    public let detail: String
}

public struct IdentityVerifyReport: Codable, Equatable, Sendable {
    public let ok: Bool
    public let checks: [IdentityCheckItem]
}

public struct IdentityStatusRow: Codable, Equatable, Sendable {
    public let name: String
    public let role: IdentityRole
    public let policy: KeyApprovalPolicy
    public let principal: String?
    public let presentInStore: Bool
    public let fingerprintSHA256: String?
    public let pubFilePath: String
    public let pubFileMatches: Bool
    public let allowedSignersSynced: Bool
}

public protocol IdentityKeyProvisioning: HardwareKeySigner {
    func createKey(name: String, approvalPolicy: KeyApprovalPolicy) throws -> ManagedKeyMetadata
    func listKeys() -> [ManagedKeyMetadata]
}

extension SecureEnclaveKeyStore: IdentityKeyProvisioning {}

public struct IdentityManager: Sendable {
    public static let allowedSignersBegin = "# >>> enclave-ssh-queue managed signers >>>"
    public static let allowedSignersEnd = "# <<< enclave-ssh-queue managed signers <<<"
    public static let sshConfigBegin = "# >>> enclave-ssh-queue github >>>"
    public static let sshConfigEnd = "# <<< enclave-ssh-queue github <<<"

    public let homeDirectory: URL
    public let profileURL: URL
    public let socketURL: URL

    public init(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        profileURL: URL? = nil,
        socketURL: URL? = nil
    ) {
        self.homeDirectory = homeDirectory
        self.profileURL = profileURL ?? Self.defaultProfileURL(homeDirectory: homeDirectory)
        self.socketURL = socketURL ?? homeDirectory
            .appendingPathComponent("Library/Application Support/enclave-ssh-queue", isDirectory: true)
            .appendingPathComponent("agent.sock")
    }

    public static func defaultProfileURL(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> URL {
        homeDirectory
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("enclave-ssh-queue", isDirectory: true)
            .appendingPathComponent("identities.json")
    }

    public func resolvePath(_ raw: String) -> URL {
        if raw == "~" {
            return homeDirectory
        }
        if raw.hasPrefix("~/") {
            let suffix = String(raw.dropFirst(2))
            return homeDirectory.appendingPathComponent(suffix)
        }
        return URL(fileURLWithPath: raw)
    }

    public func validateProfile(_ profile: IdentityProfile) throws {
        guard profile.schemaVersion == 1 else {
            throw IdentityManagerError.invalidProfile("지원하지 않는 schemaVersion=\(profile.schemaVersion)")
        }
        guard !profile.identities.isEmpty else {
            throw IdentityManagerError.invalidProfile("identities 목록이 비어 있습니다.")
        }
        var seenNames: Set<String> = []
        var seenFiles: Set<String> = []
        for spec in profile.identities {
            if !seenNames.insert(spec.name).inserted {
                throw IdentityManagerError.invalidProfile("중복 키 이름: \(spec.name)")
            }
            if spec.publicKeyFilename.contains("/") || spec.publicKeyFilename.contains("..") || spec.publicKeyFilename.isEmpty {
                throw IdentityManagerError.invalidProfile("안전하지 않은 공개키 파일명: \(spec.publicKeyFilename)")
            }
            if !seenFiles.insert(spec.publicKeyFilename).inserted {
                throw IdentityManagerError.invalidProfile("중복 공개키 파일명: \(spec.publicKeyFilename)")
            }
            if spec.role.isSigning {
                guard let p = spec.principal, !p.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw IdentityManagerError.invalidProfile("서명 키 '\(spec.name)'에는 principal이 필요합니다.")
                }
            }
            if spec.role == .humanSigning && spec.policy == .autoSign {
                throw IdentityManagerError.invalidProfile("사람 서명 키 '\(spec.name)'에 auto-sign 정책을 부여할 수 없습니다.")
            }
            if spec.role == .humanAuth && spec.policy == .autoSign {
                throw IdentityManagerError.invalidProfile("사람 인증 키 '\(spec.name)'에 auto-sign 정책을 부여할 수 없습니다.")
            }
        }
    }

    public func initProfile(_ profile: IdentityProfile, force: Bool = false) throws -> URL {
        try validateProfile(profile)
        if FileManager.default.fileExists(atPath: profileURL.path) && !force {
            throw IdentityManagerError.profileAlreadyExists(profileURL.path)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(profile)
        try writeAtomically(data: data, to: profileURL, mode: 0o600, dirMode: 0o700)
        return profileURL
    }

    public func loadProfile() throws -> IdentityProfile {
        guard FileManager.default.fileExists(atPath: profileURL.path) else {
            throw IdentityManagerError.profileNotFound(profileURL.path)
        }
        let data = try Data(contentsOf: profileURL)
        let profile = try JSONDecoder().decode(IdentityProfile.self, from: data)
        try validateProfile(profile)
        return profile
    }

    public func apply(
        keyStore: any IdentityKeyProvisioning,
        dryRun: Bool = false,
        now: Date = Date()
    ) throws -> IdentityApplyReport {
        let profile = try loadProfile()
        let sshDir = resolvePath(profile.sshDirectory)
        let existingByName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })

        var createdKeys: [String] = []
        var existingKeys: [String] = []
        var exportedPubFiles: [String] = []
        var updatedFiles: [String] = []
        var unchangedFiles: [String] = []
        var warnings: [String] = []
        var resolvedMeta: [String: ManagedKeyMetadata] = existingByName

        for spec in profile.identities {
            if let existing = existingByName[spec.name] {
                existingKeys.append(spec.name)
                if existing.approvalPolicy != spec.policy {
                    warnings.append(
                        "키 '\(spec.name)' 정책이 프로파일(\(spec.policy.rawValue))과 다릅니다(현재: \(existing.approvalPolicy.rawValue))."
                    )
                }
            } else {
                createdKeys.append(spec.name)
                if !dryRun {
                    let meta = try keyStore.createKey(name: spec.name, approvalPolicy: spec.policy)
                    resolvedMeta[spec.name] = meta
                }
            }
        }

        // Export .pub files
        for spec in profile.identities {
            let pubURL = sshDir.appendingPathComponent(spec.publicKeyFilename)
            guard let meta = resolvedMeta[spec.name] else {
                exportedPubFiles.append(pubURL.path)
                continue
            }
            let desired = meta.publicKeyOpenSSH + "\n"
            let changed = try writeTextIfChanged(
                desired,
                to: pubURL,
                mode: 0o644,
                dirMode: 0o700,
                dryRun: dryRun
            )
            exportedPubFiles.append(pubURL.path)
            if changed {
                updatedFiles.append(pubURL.path)
            } else {
                unchangedFiles.append(pubURL.path)
            }
        }

        // Build managed allowed_signers block (preserving all existing/historical lines!)
        let allowedSignersURL = resolvePath(profile.allowedSignersPath)
        let existingAllowed = (try? String(contentsOf: allowedSignersURL, encoding: .utf8)) ?? ""
        let existingNonManagedKeys = extractPublicKeyFields(
            from: removeManagedBlock(
                from: existingAllowed,
                beginMarker: Self.allowedSignersBegin,
                endMarker: Self.allowedSignersEnd
            )
        )
        let dateFormatter = DateFormatter()
        dateFormatter.locale = Locale(identifier: "en_US_POSIX")
        dateFormatter.timeZone = TimeZone(secondsFromGMT: 0)
        dateFormatter.dateFormat = "yyyyMMdd"

        var signerLines: [String] = []
        for spec in profile.identities where spec.role.isSigning {
            guard let principal = spec.principal, let meta = resolvedMeta[spec.name] else { continue }
            let parts = meta.publicKeyOpenSSH.split(separator: " ")
            guard parts.count >= 2 else { continue }
            let keyType = String(parts[0])
            let keyB64 = String(parts[1])
            // Skip duplicate if an identical (principal, keyB64) already exists outside the managed block.
            if existingNonManagedKeys.contains("\(principal)|\(keyB64)") {
                continue
            }
            // Keep existing managed valid-after/valid-before dates if identical key already in managed block for byte-idempotency!
            if let preserved = findExistingManagedLine(
                in: existingAllowed,
                beginMarker: Self.allowedSignersBegin,
                endMarker: Self.allowedSignersEnd,
                principal: principal,
                keyBase64: keyB64
            ) {
                signerLines.append(preserved)
            } else {
                let validAfter = dateFormatter.string(from: now)
                let validBefore = dateFormatter.string(
                    from: Calendar(identifier: .gregorian).date(byAdding: .day, value: max(1, spec.validDays), to: now) ?? now
                )
                signerLines.append(
                    "\(principal) valid-after=\"\(validAfter)\",valid-before=\"\(validBefore)\",namespaces=\"git\" \(keyType) \(keyB64)"
                )
            }
        }
        let mergedAllowed = upsertManagedBlock(
            in: existingAllowed,
            beginMarker: Self.allowedSignersBegin,
            endMarker: Self.allowedSignersEnd,
            bodyLines: signerLines
        )
        if try writeTextIfChanged(mergedAllowed, to: allowedSignersURL, mode: 0o644, dirMode: 0o700, dryRun: dryRun) {
            updatedFiles.append(allowedSignersURL.path)
        } else {
            unchangedFiles.append(allowedSignersURL.path)
        }

        // Update ~/.ssh/config managed block for Host <sshHostAlias>
        if let authSpec = profile.identities.first(where: { $0.role == .humanAuth }) {
            let sshConfigURL = resolvePath(profile.sshConfigPath)
            let existingSSHConfig = (try? String(contentsOf: sshConfigURL, encoding: .utf8)) ?? ""
            let pubPathDisplay = "\(profile.sshDirectory)/\(authSpec.publicKeyFilename)"
            let sshBlockLines = [
                "Host \(profile.sshHostAlias)",
                "  HostName \(profile.sshHostName)",
                "  User \(profile.sshUser)",
                "  IdentityAgent \"\(socketURL.path)\"",
                "  IdentityFile \(pubPathDisplay)",
                "  IdentitiesOnly yes",
            ]
            let mergedSSH = upsertManagedBlock(
                in: existingSSHConfig,
                beginMarker: Self.sshConfigBegin,
                endMarker: Self.sshConfigEnd,
                bodyLines: sshBlockLines
            )
            if try writeTextIfChanged(mergedSSH, to: sshConfigURL, mode: 0o600, dirMode: 0o700, dryRun: dryRun) {
                updatedFiles.append(sshConfigURL.path)
            } else {
                unchangedFiles.append(sshConfigURL.path)
            }
        }

        // Optionally append human-signing fingerprint(s) to configured humanSignersPath (never AI keys!)
        if let humanSignersRaw = profile.humanSignersPath, !humanSignersRaw.isEmpty {
            let hsURL = resolvePath(humanSignersRaw)
            let existingHS = (try? String(contentsOf: hsURL, encoding: .utf8)) ?? ""
            var lines = existingHS
                .split(separator: "\n", omittingEmptySubsequences: true)
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            for spec in profile.identities where spec.role == .humanSigning {
                if let meta = resolvedMeta[spec.name], !lines.contains(meta.fingerprint) {
                    lines.append(meta.fingerprint)
                }
            }
            let renderedHS = lines.isEmpty ? "" : (lines.joined(separator: "\n") + "\n")
            if try writeTextIfChanged(renderedHS, to: hsURL, mode: 0o600, dirMode: 0o700, dryRun: dryRun) {
                updatedFiles.append(hsURL.path)
            } else {
                unchangedFiles.append(hsURL.path)
            }
        }

        return IdentityApplyReport(
            dryRun: dryRun,
            createdKeys: createdKeys,
            existingKeys: existingKeys,
            exportedPubFiles: exportedPubFiles,
            updatedFiles: updatedFiles,
            unchangedFiles: unchangedFiles,
            warnings: warnings
        )
    }

    public func status(keyStore: any IdentityKeyProvisioning) throws -> [IdentityStatusRow] {
        let profile = try loadProfile()
        let sshDir = resolvePath(profile.sshDirectory)
        let byName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })
        let allowedText = (try? String(contentsOf: resolvePath(profile.allowedSignersPath), encoding: .utf8)) ?? ""
        let allowedKeys = extractPublicKeyFields(from: allowedText)

        return profile.identities.map { spec in
            let meta = byName[spec.name]
            let pubURL = sshDir.appendingPathComponent(spec.publicKeyFilename)
            let diskPub = (try? String(contentsOf: pubURL, encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let pubMatches = (meta != nil && diskPub == meta?.publicKeyOpenSSH)
            var signersSynced = true
            if spec.role.isSigning {
                if let principal = spec.principal, let meta {
                    let parts = meta.publicKeyOpenSSH.split(separator: " ")
                    let b64 = parts.count >= 2 ? String(parts[1]) : ""
                    signersSynced = allowedKeys.contains("\(principal)|\(b64)")
                } else {
                    signersSynced = false
                }
            }
            return IdentityStatusRow(
                name: spec.name,
                role: spec.role,
                policy: spec.policy,
                principal: spec.principal,
                presentInStore: meta != nil,
                fingerprintSHA256: meta?.fingerprint,
                pubFilePath: pubURL.path,
                pubFileMatches: pubMatches,
                allowedSignersSynced: signersSynced
            )
        }
    }

    public func verify(keyStore: any IdentityKeyProvisioning) throws -> IdentityVerifyReport {
        let profile = try loadProfile()
        let rows = try status(keyStore: keyStore)
        let byName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })
        var checks: [IdentityCheckItem] = []

        checks.append(
            IdentityCheckItem(
                check: "profile-schema",
                passed: true,
                detail: "\(profile.identities.count)개 신원 규격 유효 (\(profileURL.path))"
            )
        )

        for row in rows {
            checks.append(
                IdentityCheckItem(
                    check: "key-present:\(row.name)",
                    passed: row.presentInStore,
                    detail: row.presentInStore
                        ? "존재 (\(row.fingerprintSHA256 ?? "-"))"
                        : "저장소에 없음 (enclave-ssh-queue identity apply 필요)"
                )
            )
            if let meta = byName[row.name] {
                let policyOK = meta.approvalPolicy == row.policy
                checks.append(
                    IdentityCheckItem(
                        check: "key-policy:\(row.name)",
                        passed: policyOK,
                        detail: policyOK
                            ? "일치 (\(meta.approvalPolicy.rawValue))"
                            : "불일치 (기대=\(row.policy.rawValue), 실제=\(meta.approvalPolicy.rawValue))"
                    )
                )
            }
            checks.append(
                IdentityCheckItem(
                    check: "pub-file:\(row.name)",
                    passed: row.pubFileMatches,
                    detail: row.pubFileMatches ? "일치 (\(row.pubFilePath))" : "누락 또는 불일치 (\(row.pubFilePath))"
                )
            )
            if row.role.isSigning {
                checks.append(
                    IdentityCheckItem(
                        check: "allowed-signers:\(row.name)",
                        passed: row.allowedSignersSynced,
                        detail: row.allowedSignersSynced
                            ? "등록됨 (\(row.principal ?? "-"))"
                            : "allowed_signers 누락 (\(row.principal ?? "-"))"
                    )
                )
            }
        }

        // Security invariant: humanSignersPath must contain human signing key(s) and ZERO agent/auto-sign keys!
        if let hsRaw = profile.humanSignersPath, !hsRaw.isEmpty {
            let hsURL = resolvePath(hsRaw)
            let hsText = (try? String(contentsOf: hsURL, encoding: .utf8)) ?? ""
            let hsSet = Set(
                hsText.split(separator: "\n", omittingEmptySubsequences: true)
                    .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            )
            let humanFPs = profile.identities
                .filter { $0.role == .humanSigning }
                .compactMap { byName[$0.name]?.fingerprint }
            let agentFPs = profile.identities
                .filter { $0.role == .agentSigning || $0.policy == .autoSign }
                .compactMap { byName[$0.name]?.fingerprint }

            let allHumanPresent = !humanFPs.isEmpty && humanFPs.allSatisfy { hsSet.contains($0) }
            checks.append(
                IdentityCheckItem(
                    check: "human-signers:human-present",
                    passed: allHumanPresent,
                    detail: allHumanPresent ? "사람 서명 지문 등록 확인" : "사람 서명 지문 누락 (\(hsURL.path))"
                )
            )
            let leakedAgents = agentFPs.filter { hsSet.contains($0) }
            checks.append(
                IdentityCheckItem(
                    check: "human-signers:no-agent-leak",
                    passed: leakedAgents.isEmpty,
                    detail: leakedAgents.isEmpty
                        ? "AI/자동 서명 키 혼입 0건"
                        : "위험: AI 키 지문이 human-signers에 포함됨 (\(leakedAgents.joined(separator: ", ")))"
                )
            )
        }

        let allPassed = checks.allSatisfy { $0.passed }
        return IdentityVerifyReport(ok: allPassed, checks: checks)
    }

    // MARK: - Pure Managed-Block Helpers

    public func upsertManagedBlock(
        in existing: String,
        beginMarker: String,
        endMarker: String,
        bodyLines: [String]
    ) -> String {
        let cleaned = removeManagedBlock(from: existing, beginMarker: beginMarker, endMarker: endMarker)
        if bodyLines.isEmpty {
            return cleaned
        }
        let block = ([beginMarker] + bodyLines + [endMarker]).joined(separator: "\n") + "\n"
        if cleaned.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return block
        }
        let trimmedTail = cleaned.hasSuffix("\n") ? cleaned : (cleaned + "\n")
        return trimmedTail + block
    }

    public func removeManagedBlock(from text: String, beginMarker: String, endMarker: String) -> String {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var out: [String] = []
        var skipping = false
        for line in lines {
            if line.trimmingCharacters(in: .whitespaces) == beginMarker {
                skipping = true
                continue
            }
            if skipping {
                if line.trimmingCharacters(in: .whitespaces) == endMarker {
                    skipping = false
                }
                continue
            }
            out.append(line)
        }
        while let last = out.last, last.isEmpty {
            out.removeLast()
        }
        return out.isEmpty ? "" : (out.joined(separator: "\n") + "\n")
    }

    private func findExistingManagedLine(
        in text: String,
        beginMarker: String,
        endMarker: String,
        principal: String,
        keyBase64: String
    ) -> String? {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var inside = false
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == beginMarker {
                inside = true
                continue
            }
            if trimmed == endMarker {
                inside = false
                continue
            }
            if inside {
                let parts = trimmed.split(separator: " ").map(String.init)
                if let first = parts.first, first == principal, parts.contains(keyBase64) {
                    return trimmed
                }
            }
        }
        return nil
    }

    private func extractPublicKeyFields(from allowedSignersText: String) -> Set<String> {
        var result: Set<String> = []
        for raw in allowedSignersText.split(separator: "\n", omittingEmptySubsequences: true) {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let tokens = trimmed.split(separator: " ").map(String.init)
            guard tokens.count >= 3 else { continue }
            let principal = tokens[0]
            // Key base64 is the token immediately following key type (ecdsa-sha2-*, ssh-ed25519, ssh-rsa).
            for idx in 1..<(tokens.count - 1) {
                let tok = tokens[idx]
                if tok.hasPrefix("ecdsa-sha2-") || tok.hasPrefix("ssh-") || tok.hasPrefix("sk-") {
                    result.insert("\(principal)|\(tokens[idx + 1])")
                    break
                }
            }
        }
        return result
    }

    private func writeTextIfChanged(
        _ content: String,
        to url: URL,
        mode: mode_t,
        dirMode: mode_t,
        dryRun: Bool
    ) throws -> Bool {
        let existing = try? String(contentsOf: url, encoding: .utf8)
        if existing == content {
            return false
        }
        if !dryRun {
            try writeAtomically(data: Data(content.utf8), to: url, mode: mode, dirMode: dirMode)
        }
        return true
    }

    private func writeAtomically(data: Data, to url: URL, mode: mode_t, dirMode: mode_t) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        chmod(dir.path, dirMode)
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
        let fd = open(tmp.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, mode)
        guard fd >= 0 else {
            throw IdentityManagerError.ioFailure("임시 파일 생성 실패: \(tmp.path) (errno=\(errno))")
        }
        var writeOK = true
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let written = write(fd, base.advanced(by: offset), data.count - offset)
                if written <= 0 {
                    writeOK = false
                    break
                }
                offset += written
            }
        }
        let closeStatus = close(fd)
        guard writeOK && closeStatus == 0 else {
            unlink(tmp.path)
            throw IdentityManagerError.ioFailure("파일 쓰기 실패: \(url.path)")
        }
        chmod(tmp.path, mode)
        guard rename(tmp.path, url.path) == 0 else {
            unlink(tmp.path)
            throw IdentityManagerError.ioFailure("원자 교체 실패: \(url.path) (errno=\(errno))")
        }
    }
}
