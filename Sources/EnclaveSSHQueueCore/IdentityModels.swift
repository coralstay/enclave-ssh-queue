// ---
// title: IdentityModels
// description: 사람·기계(AI) SSH 신원 프로파일·역할·적용/검증/상태 보고서 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] IdentityManager의 선언적 프로파일 스키마, 역할 열거형, 오류 및 결과 보고서 모델을
//   파일 시스템 동기화 로직에서 분리해 계약을 명확히 유지한다.
// [동작] IdentityRole, IdentitySpec, IdentityProfile, 보고서 타입과 IdentityKeyProvisioning 프로토콜을 정의한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/IdentityAndReasonContextTests.swift의 프로파일 직렬화·검증 테스트로 확인한다.
// [한계] 데이터 모델 정의만 포함하며 파일 쓰기와 검증 실행은 IdentityManager가 담당한다.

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
        agentNames: [String] = ["ai-sign-antigravity", "ai-sign-claude-code"],
        humanSignersPath: String? = nil
    ) -> IdentityProfile {
        var specs: [IdentitySpec] = [
            IdentitySpec(
                name: "human-auth-github",
                role: .humanAuth,
                policy: .toggleClick,
                principal: nil,
                publicKeyFilename: "enclave_ssh_queue_github_auth.pub",
                validDays: 365
            ),
            IdentitySpec(
                name: "human-sign-git",
                role: .humanSigning,
                policy: humanSigningPolicy,
                principal: "human",
                publicKeyFilename: "enclave_ssh_queue_git_signing.pub",
                validDays: 365
            ),
        ]
        for rawAgent in agentNames {
            let trimmed = rawAgent.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let fileSafeName = trimmed.replacingOccurrences(of: "-", with: "_")
            specs.append(
                IdentitySpec(
                    name: trimmed,
                    role: .agentSigning,
                    policy: .autoSign,
                    principal: trimmed,
                    publicKeyFilename: "enclave_ssh_queue_\(fileSafeName).pub",
                    validDays: 365
                )
            )
        }
        return IdentityProfile(humanSignersPath: humanSignersPath, identities: specs)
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
