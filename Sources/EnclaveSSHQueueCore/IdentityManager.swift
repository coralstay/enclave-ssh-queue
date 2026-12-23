// ---
// title: IdentityManager
// description: 사람·기계(AI 에이전트) GitHub 인증·커밋 서명 키 전 생애주기 선언적 관리 모듈(init·apply·verify·status)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] 사람 인증·서명 키와 인공지능 에이전트 서명 키의 생성·공개키 내보내기·allowed_signers·SSH 설정·검증이
//   외부 스크립트나 수동 절차에 흩어져 있어, 이를 enclave-ssh-queue 내부의 독립 모듈로 응집한다.
// [동작] 선언적 프로파일(identities.json)을 검증·적재하고 누락 키 생성, .pub 내보내기, 마커 블록 기반 비파괴
//   allowed_signers/ssh_config 갱신, human-signers 분리 검증(Fail-Closed)을 멱등적으로 수행한다.
// [확인] 임시 HOME 디렉터리 대상 단위·종단간 테스트(IdentityAndReasonContextTests)에서 바이트 멱등성·구 키 보존·권한 분리를 검증한다.
// [한계] 공개 저장소 경계를 지키기 위해 개인 계정명·이메일·사설 경로를 하드코딩하지 않으며, GitHub 원격 키 등록은 명시 플래그 시에만 수행한다.

import Foundation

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
            return homeDirectory.appendingPathComponent(String(raw.dropFirst(2)))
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
        var seenFilenames: Set<String> = []
        for spec in profile.identities {
            try validateIdentitySpec(spec, seenNames: &seenNames, seenFilenames: &seenFilenames)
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
        let provisioned = try provisionMissingKeys(profile: profile, keyStore: keyStore, dryRun: dryRun)
        var updatedFiles: [String] = []
        var unchangedFiles: [String] = []

        let exportedPubFiles = try exportPublicKeyFiles(
            profile: profile,
            resolvedMetadata: provisioned.resolvedMetadata,
            dryRun: dryRun,
            updatedFiles: &updatedFiles,
            unchangedFiles: &unchangedFiles
        )
        try syncAllowedSignersFile(
            profile: profile,
            resolvedMetadata: provisioned.resolvedMetadata,
            dryRun: dryRun,
            now: now,
            updatedFiles: &updatedFiles,
            unchangedFiles: &unchangedFiles
        )
        try syncSSHConfigFile(
            profile: profile,
            dryRun: dryRun,
            updatedFiles: &updatedFiles,
            unchangedFiles: &unchangedFiles
        )
        try syncHumanSignersFile(
            profile: profile,
            resolvedMetadata: provisioned.resolvedMetadata,
            dryRun: dryRun,
            updatedFiles: &updatedFiles,
            unchangedFiles: &unchangedFiles
        )

        return IdentityApplyReport(
            dryRun: dryRun,
            createdKeys: provisioned.createdKeys,
            existingKeys: provisioned.existingKeys,
            exportedPubFiles: exportedPubFiles,
            updatedFiles: updatedFiles,
            unchangedFiles: unchangedFiles,
            warnings: provisioned.warnings
        )
    }

    public func status(keyStore: any IdentityKeyProvisioning) throws -> [IdentityStatusRow] {
        let profile = try loadProfile()
        let sshDirectory = resolvePath(profile.sshDirectory)
        let metadataByName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })
        let allowedText = (try? String(contentsOf: resolvePath(profile.allowedSignersPath), encoding: .utf8)) ?? ""
        let allowedKeySet = extractPublicKeyFields(from: allowedText)

        return profile.identities.map { spec in
            buildStatusRow(
                for: spec,
                metadata: metadataByName[spec.name],
                sshDirectory: sshDirectory,
                allowedKeySet: allowedKeySet
            )
        }
    }

    public func verify(keyStore: any IdentityKeyProvisioning) throws -> IdentityVerifyReport {
        let profile = try loadProfile()
        let rows = try status(keyStore: keyStore)
        let metadataByName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })
        var checks: [IdentityCheckItem] = [
            IdentityCheckItem(
                check: "profile-schema",
                passed: true,
                detail: "\(profile.identities.count)개 신원 규격 유효 (\(profileURL.path))"
            ),
        ]

        for row in rows {
            appendRowChecks(for: row, metadata: metadataByName[row.name], into: &checks)
        }
        appendHumanSignersChecks(profile: profile, metadataByName: metadataByName, into: &checks)

        return IdentityVerifyReport(ok: checks.allSatisfy(\.passed), checks: checks)
    }

    private func validateIdentitySpec(
        _ spec: IdentitySpec,
        seenNames: inout Set<String>,
        seenFilenames: inout Set<String>
    ) throws {
        if !seenNames.insert(spec.name).inserted {
            throw IdentityManagerError.invalidProfile("중복 키 이름: \(spec.name)")
        }
        if spec.publicKeyFilename.contains("/") || spec.publicKeyFilename.contains("..") || spec.publicKeyFilename.isEmpty {
            throw IdentityManagerError.invalidProfile("안전하지 않은 공개키 파일명: \(spec.publicKeyFilename)")
        }
        if !seenFilenames.insert(spec.publicKeyFilename).inserted {
            throw IdentityManagerError.invalidProfile("중복 공개키 파일명: \(spec.publicKeyFilename)")
        }
        if spec.role.isSigning {
            guard let principal = spec.principal, !principal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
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

    private func buildStatusRow(
        for spec: IdentitySpec,
        metadata: ManagedKeyMetadata?,
        sshDirectory: URL,
        allowedKeySet: Set<String>
    ) -> IdentityStatusRow {
        let pubURL = sshDirectory.appendingPathComponent(spec.publicKeyFilename)
        let diskPubLine = (try? String(contentsOf: pubURL, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let pubMatches = (metadata != nil && diskPubLine == metadata?.publicKeyOpenSSH)
        var signersSynced = true
        if spec.role.isSigning {
            if let principal = spec.principal, let metadata {
                let parts = metadata.publicKeyOpenSSH.split(separator: " ")
                let base64Key = parts.count >= 2 ? String(parts[1]) : ""
                signersSynced = allowedKeySet.contains("\(principal)|\(base64Key)")
            } else {
                signersSynced = false
            }
        }
        return IdentityStatusRow(
            name: spec.name,
            role: spec.role,
            policy: spec.policy,
            principal: spec.principal,
            presentInStore: metadata != nil,
            fingerprintSHA256: metadata?.fingerprint,
            pubFilePath: pubURL.path,
            pubFileMatches: pubMatches,
            allowedSignersSynced: signersSynced
        )
    }

    private func appendRowChecks(
        for row: IdentityStatusRow,
        metadata: ManagedKeyMetadata?,
        into checks: inout [IdentityCheckItem]
    ) {
        checks.append(
            IdentityCheckItem(
                check: "key-present:\(row.name)",
                passed: row.presentInStore,
                detail: row.presentInStore
                    ? "존재 (\(row.fingerprintSHA256 ?? "-"))"
                    : "저장소에 없음 (enclave-ssh-queue identity apply 필요)"
            )
        )
        if let metadata {
            let policyMatches = metadata.approvalPolicy == row.policy
            checks.append(
                IdentityCheckItem(
                    check: "key-policy:\(row.name)",
                    passed: policyMatches,
                    detail: policyMatches
                        ? "일치 (\(metadata.approvalPolicy.rawValue))"
                        : "불일치 (기대=\(row.policy.rawValue), 실제=\(metadata.approvalPolicy.rawValue))"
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

    private func appendHumanSignersChecks(
        profile: IdentityProfile,
        metadataByName: [String: ManagedKeyMetadata],
        into checks: inout [IdentityCheckItem]
    ) {
        guard let humanSignersRaw = profile.humanSignersPath, !humanSignersRaw.isEmpty else { return }
        let humanSignersURL = resolvePath(humanSignersRaw)
        let humanSignersText = (try? String(contentsOf: humanSignersURL, encoding: .utf8)) ?? ""
        let fingerprintSet = Set(
            humanSignersText.split(separator: "\n", omittingEmptySubsequences: true)
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
        )
        let humanFingerprints = profile.identities
            .filter { $0.role == .humanSigning }
            .compactMap { metadataByName[$0.name]?.fingerprint }
        let agentFingerprints = profile.identities
            .filter { $0.role == .agentSigning || $0.policy == .autoSign }
            .compactMap { metadataByName[$0.name]?.fingerprint }

        let allHumanPresent = !humanFingerprints.isEmpty && humanFingerprints.allSatisfy { fingerprintSet.contains($0) }
        checks.append(
            IdentityCheckItem(
                check: "human-signers:human-present",
                passed: allHumanPresent,
                detail: allHumanPresent ? "사람 서명 지문 등록 확인" : "사람 서명 지문 누락 (\(humanSignersURL.path))"
            )
        )
        let leakedAgentFingerprints = agentFingerprints.filter { fingerprintSet.contains($0) }
        checks.append(
            IdentityCheckItem(
                check: "human-signers:no-agent-leak",
                passed: leakedAgentFingerprints.isEmpty,
                detail: leakedAgentFingerprints.isEmpty
                    ? "AI/자동 서명 키 혼입 0건"
                    : "위험: AI 키 지문이 human-signers에 포함됨 (\(leakedAgentFingerprints.joined(separator: ", ")))"
            )
        )
    }
}
