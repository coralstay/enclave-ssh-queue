// ---
// title: SecureEnclaveKeyModels
// description: Secure Enclave 키 승인 정책·오류·Touch ID 생체 인증 해제기·영속 레코드 모델
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 키 정책(toggle-click/auto-sign/biometry-timed), LAContext 인증 토큰, 생체 인증 해제기,
//   영속 JSON 레코드를 SecureEnclaveKeyStore 구현과 분리해 암호화 정책과 디스크 저장 경계를 명확히 한다.
// [동작] macOS LocalAuthentication 기반 Touch ID 평가 및 StoredEnclaveKeyRecord 하위 호환 디코딩을 제공한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 키 정책·잠금 세션 테스트와 호스트 macOS Touch ID 실행으로 검증한다.
// [한계] LAContext는 비-Sendable Apple 시스템 객체이므로 LAContextAuthToken만 NSLock 동기화를 유지한다.

import Foundation
import LocalAuthentication
import Security

public enum KeyApprovalPolicy: String, Codable, Equatable, CaseIterable, Sendable {
    /// Human key: Secure Enclave non-exportable + Touch ID toggle ON + explicit mouse click in outbox.
    case toggleClick = "toggle-click"
    /// AI agent key: Secure Enclave non-exportable + immediate signing with durable outbox audit log.
    case autoSign = "auto-sign"
    /// Legacy hardware biometry ACL (.biometryCurrentSet, macOS 300s firmware cap).
    case biometryTimed = "biometry-timed"

    public var displayBadge: String {
        switch self {
        case .toggleClick: return "사람 · Touch ID 토글+클릭"
        case .autoSign: return "AI · 자동 서명"
        case .biometryTimed: return "사람 · Touch ID 5분 제한"
        }
    }

    public var isHumanPolicy: Bool {
        self != .autoSign
    }

    public var requiresManualQueueApproval: Bool {
        self != .autoSign
    }

    public var requiresUnlockedSession: Bool {
        self == .toggleClick || self == .biometryTimed
    }

    public var requiresHardwareBiometryACL: Bool {
        self == .biometryTimed
    }
}

public enum KeyStoreError: Error, LocalizedError, Sendable {
    case secureEnclaveUnavailable
    case invalidKeyName(String)
    case duplicateKeyName(String)
    case keyNotFound(String)
    case accessControlCreationFailed(String)
    case biometricTokenRequired
    case biometricTokenInvalidated
    case insecureFileOperation(String)

    public var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable:
            return "이 Mac 환경에서 Apple Secure Enclave를 사용할 수 없습니다."
        case let .invalidKeyName(name):
            return "잘못된 키 이름입니다: '\(name)' (영문·숫자·하이픈·밑줄·점 1~64자만 허용)"
        case let .duplicateKeyName(name):
            return "같은 이름의 키가 이미 존재합니다: '\(name)'"
        case let .keyNotFound(identifier):
            return "키를 찾을 수 없습니다: '\(identifier)'"
        case let .accessControlCreationFailed(detail):
            return "SecAccessControl 생성에 실패했습니다: \(detail)"
        case .biometricTokenRequired:
            return "Touch ID 승인 토글을 먼저 켜야 합니다."
        case .biometricTokenInvalidated:
            return "승인 토글이 잠겼거나 만료되었습니다. 다시 Touch ID로 켜 주세요."
        case let .insecureFileOperation(detail):
            return "안전한 파일 작업에 실패했습니다: \(detail)"
        }
    }
}

public final class LAContextAuthToken: AuthSessionToken, @unchecked Sendable {
    private let lock = NSLock()
    private var context: LAContext?
    public let mode: BiometricAuthMode

    public init(context: LAContext, mode: BiometricAuthMode) {
        self.context = context
        self.mode = mode
    }

    public func currentContext() -> LAContext? {
        lock.lock()
        defer { lock.unlock() }
        return context
    }

    public var isValid: Bool {
        lock.lock()
        defer { lock.unlock() }
        return context != nil
    }

    public func invalidate() {
        lock.lock()
        let previousContext = context
        context = nil
        lock.unlock()
        previousContext?.invalidate()
    }
}

public struct MacOSBiometricUnlocker: BiometricUnlocker {
    public init() {}

    public func unlock(mode: BiometricAuthMode, reason: String) async throws -> any AuthSessionToken {
        let context = LAContext()
        context.localizedReason = reason
        context.localizedCancelTitle = "취소"

        switch mode {
        case .toggle:
            return try await evaluateTogglePolicy(context: context, reason: reason)
        case let .timed(duration):
            return try await evaluateTimedAccessControl(context: context, duration: duration, reason: reason)
        }
    }

    private func evaluateTogglePolicy(context: LAContext, reason: String) async throws -> any AuthSessionToken {
        context.touchIDAuthenticationAllowableReuseDuration = LATouchIDAuthenticationMaximumAllowableReuseDuration
        var authError: NSError?
        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        let token = LAContextAuthToken(context: context, mode: .toggle)
        return try await withCheckedThrowingContinuation { continuation in
            context.evaluatePolicy(policy, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: token)
                } else {
                    token.invalidate()
                    let message = error?.localizedDescription ?? "Touch ID 인증이 취소되었거나 실패했습니다."
                    continuation.resume(throwing: UnlockSessionError.authenticationFailed(message))
                }
            }
        }
    }

    private func evaluateTimedAccessControl(
        context: LAContext,
        duration: TimeInterval,
        reason: String
    ) async throws -> any AuthSessionToken {
        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &cfError
        ) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "unknown"
            throw KeyStoreError.accessControlCreationFailed(detail)
        }
        context.touchIDAuthenticationAllowableReuseDuration = min(
            duration,
            LATouchIDAuthenticationMaximumAllowableReuseDuration
        )
        let token = LAContextAuthToken(context: context, mode: .timed(duration))
        return try await withCheckedThrowingContinuation { continuation in
            context.evaluateAccessControl(accessControl, operation: .useKeySign, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: token)
                } else {
                    token.invalidate()
                    let message = error?.localizedDescription ?? "Touch ID 인증이 취소되었거나 실패했습니다."
                    continuation.resume(throwing: UnlockSessionError.authenticationFailed(message))
                }
            }
        }
    }
}

public struct StoredEnclaveKeyRecord: Codable, Equatable, Sendable {
    public let id: UUID
    public let name: String
    public let requiresBiometry: Bool
    public let approvalPolicy: KeyApprovalPolicy
    public let publicKeyBlobBase64: String
    public let publicKeyOpenSSH: String
    public let enclaveDataRepresentationBase64: String
    public let createdAt: Date

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case requiresBiometry
        case approvalPolicy
        case publicKeyBlobBase64
        case publicKeyOpenSSH
        case enclaveDataRepresentationBase64
        case createdAt
    }

    public init(
        id: UUID,
        name: String,
        approvalPolicy: KeyApprovalPolicy,
        publicKeyBlobBase64: String,
        publicKeyOpenSSH: String,
        enclaveDataRepresentationBase64: String,
        createdAt: Date
    ) {
        self.id = id
        self.name = name
        self.approvalPolicy = approvalPolicy
        self.requiresBiometry = approvalPolicy.requiresHardwareBiometryACL
        self.publicKeyBlobBase64 = publicKeyBlobBase64
        self.publicKeyOpenSSH = publicKeyOpenSSH
        self.enclaveDataRepresentationBase64 = enclaveDataRepresentationBase64
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(UUID.self, forKey: .id)
        self.name = try container.decode(String.self, forKey: .name)
        let legacyBiometry = try container.decodeIfPresent(Bool.self, forKey: .requiresBiometry) ?? false
        self.requiresBiometry = legacyBiometry
        if let decodedPolicy = try container.decodeIfPresent(KeyApprovalPolicy.self, forKey: .approvalPolicy) {
            self.approvalPolicy = decodedPolicy
        } else {
            self.approvalPolicy = legacyBiometry ? .biometryTimed : .toggleClick
        }
        self.publicKeyBlobBase64 = try container.decode(String.self, forKey: .publicKeyBlobBase64)
        self.publicKeyOpenSSH = try container.decode(String.self, forKey: .publicKeyOpenSSH)
        self.enclaveDataRepresentationBase64 = try container.decode(String.self, forKey: .enclaveDataRepresentationBase64)
        self.createdAt = try container.decode(Date.self, forKey: .createdAt)
    }

    public func toMetadata() throws -> ManagedKeyMetadata {
        guard let blob = Data(base64Encoded: publicKeyBlobBase64) else {
            throw KeyStoreError.insecureFileOperation("손상된 공개키 Base64 데이터 (\(name))")
        }
        return ManagedKeyMetadata(
            id: id,
            name: name,
            fingerprint: OpenSSHECDSA.fingerprintSHA256(publicKeyBlob: blob),
            publicKeyBlob: blob,
            publicKeyOpenSSH: publicKeyOpenSSH,
            approvalPolicy: approvalPolicy,
            createdAt: createdAt
        )
    }
}
