// ---
// title: SecureEnclaveKeyStore
// description: Apple CryptoKit Secure Enclave P-256 키 생성·영속화·하드웨어 서명 및 LocalAuthentication Touch ID 잠금 해제 구현
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 개인키 원문을 디스크나 메모리에 절대 노출하지 않고 Apple Secure Enclave 내부에 고정한 채,
//   유료 Apple Developer 인증서나 제한적 Keychain entitlement 없이도 Touch ID 1회 해제 세션으로 여러 요청을 안전하게 서명해야 한다.
// [동작] CryptoKit.SecureEnclave.P256.Signing.PrivateKey와 dataRepresentation(하드웨어 암호화 핸들)을 0600 JSON으로 원자 저장하고,
//   LAContext(evaluateAccessControl + touchIDAuthenticationAllowableReuseDuration)를 전달해 하드웨어 서명을 실행한다.
// [확인] 호스트 macOS 실측(SecureEnclave.isAvailable == true) 및 단위·통합 테스트(소프트웨어 P-256 테스트 대역 포함)로 검증한다.
// [한계] dataRepresentation은 키를 생성한 동일 Mac의 Secure Enclave UID에 묶여 있으므로 다른 기기로 이관할 수 없다.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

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
            return "생체 인증(Touch ID) 잠금 해제가 필요한 키입니다."
        case .biometricTokenInvalidated:
            return "잠금 해제 세션이 만료되었거나 잠겼습니다. 다시 Touch ID로 잠금 해제하세요."
        case let .insecureFileOperation(detail):
            return "안전한 파일 작업에 실패했습니다: \(detail)"
        }
    }
}

public final class LAContextAuthToken: AuthSessionToken, @unchecked Sendable {
    private let lock = NSLock()
    private var context: LAContext?

    public init(context: LAContext) {
        self.context = context
    }

    public func currentContext() -> LAContext? {
        lock.lock()
        defer { lock.unlock() }
        return context
    }

    public func invalidate() {
        lock.lock()
        let old = context
        context = nil
        lock.unlock()
        old?.invalidate()
    }
}

public struct MacOSBiometricUnlocker: BiometricUnlocker {
    public init() {}

    public func unlock(duration: TimeInterval, reason: String) async throws -> any AuthSessionToken {
        var cfError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &cfError
        ) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "unknown"
            throw KeyStoreError.accessControlCreationFailed(detail)
        }

        let context = LAContext()
        context.localizedReason = reason
        context.localizedCancelTitle = "취소"
        context.touchIDAuthenticationAllowableReuseDuration = min(
            duration,
            LATouchIDAuthenticationMaximumAllowableReuseDuration
        )
        let token = LAContextAuthToken(context: context)

        return try await withCheckedThrowingContinuation { continuation in
            context.evaluateAccessControl(acl, operation: .useKeySign, localizedReason: reason) { success, error in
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
    public let publicKeyBlobBase64: String
    public let publicKeyOpenSSH: String
    public let enclaveDataRepresentationBase64: String
    public let createdAt: Date

    public init(
        id: UUID,
        name: String,
        requiresBiometry: Bool,
        publicKeyBlobBase64: String,
        publicKeyOpenSSH: String,
        enclaveDataRepresentationBase64: String,
        createdAt: Date
    ) {
        self.id = id
        self.name = name
        self.requiresBiometry = requiresBiometry
        self.publicKeyBlobBase64 = publicKeyBlobBase64
        self.publicKeyOpenSSH = publicKeyOpenSSH
        self.enclaveDataRepresentationBase64 = enclaveDataRepresentationBase64
        self.createdAt = createdAt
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
            requiresBiometry: requiresBiometry,
            createdAt: createdAt
        )
    }
}

public final class SecureEnclaveKeyStore: HardwareKeySigner, @unchecked Sendable {
    public static func defaultBaseDirectory() -> URL {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport.appendingPathComponent("enclave-ssh-queue", isDirectory: true)
    }

    public let keysDirectory: URL
    private let lock = NSLock()
    private var recordsByID: [UUID: StoredEnclaveKeyRecord] = [:]
    private var metadataByID: [UUID: ManagedKeyMetadata] = [:]

    public init(baseDirectory: URL = SecureEnclaveKeyStore.defaultBaseDirectory()) throws {
        self.keysDirectory = baseDirectory.appendingPathComponent("keys", isDirectory: true)
        try Self.ensurePrivateDirectory(baseDirectory)
        try Self.ensurePrivateDirectory(keysDirectory)
        try reload()
    }

    public func reload() throws {
        let contents = try FileManager.default.contentsOfDirectory(
            at: keysDirectory,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        var nextRecords: [UUID: StoredEnclaveKeyRecord] = [:]
        var nextMeta: [UUID: ManagedKeyMetadata] = [:]

        for url in contents where url.pathExtension == "json" {
            let data = try Data(contentsOf: url)
            let record = try decoder.decode(StoredEnclaveKeyRecord.self, from: data)
            let meta = try record.toMetadata()
            nextRecords[record.id] = record
            nextMeta[record.id] = meta
        }

        lock.lock()
        recordsByID = nextRecords
        metadataByID = nextMeta
        lock.unlock()
    }

    public func createKey(name: String, requiresBiometry: Bool = true) throws -> ManagedKeyMetadata {
        try Self.validateKeyName(name)
        guard SecureEnclave.isAvailable else {
            throw KeyStoreError.secureEnclaveUnavailable
        }

        lock.lock()
        let duplicate = recordsByID.values.contains { $0.name == name }
        lock.unlock()
        if duplicate {
            throw KeyStoreError.duplicateKeyName(name)
        }

        let flags: SecAccessControlCreateFlags = requiresBiometry
            ? [.privateKeyUsage, .biometryCurrentSet]
            : [.privateKeyUsage]
        var cfError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &cfError
        ) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "unknown"
            throw KeyStoreError.accessControlCreationFailed(detail)
        }

        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: acl)
        let publicKeyBlob = try OpenSSHECDSA.encodePublicKeyBlob(
            x963PublicKey: privateKey.publicKey.x963Representation
        )
        let comment = "\(name)@enclave-ssh-queue"
        let openSSHLine = OpenSSHECDSA.formatAuthorizedKeyLine(
            publicKeyBlob: publicKeyBlob,
            comment: comment
        )

        let record = StoredEnclaveKeyRecord(
            id: UUID(),
            name: name,
            requiresBiometry: requiresBiometry,
            publicKeyBlobBase64: publicKeyBlob.base64EncodedString(),
            publicKeyOpenSSH: openSSHLine,
            enclaveDataRepresentationBase64: privateKey.dataRepresentation.base64EncodedString(),
            createdAt: Date()
        )
        let metadata = try record.toMetadata()

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let encoded = try encoder.encode(record)
        let targetURL = keysDirectory.appendingPathComponent("\(record.id.uuidString).json")
        try Self.writePrivateFileAtomically(data: encoded, to: targetURL)

        lock.lock()
        recordsByID[record.id] = record
        metadataByID[record.id] = metadata
        lock.unlock()

        return metadata
    }

    public func deleteKey(nameOrID: String) throws -> ManagedKeyMetadata {
        lock.lock()
        let matched = metadataByID.values.first {
            $0.name == nameOrID || $0.id.uuidString.caseInsensitiveCompare(nameOrID) == .orderedSame
        }
        lock.unlock()

        guard let target = matched else {
            throw KeyStoreError.keyNotFound(nameOrID)
        }

        let fileURL = keysDirectory.appendingPathComponent("\(target.id.uuidString).json")
        if FileManager.default.fileExists(atPath: fileURL.path) {
            try FileManager.default.removeItem(at: fileURL)
        }

        lock.lock()
        recordsByID.removeValue(forKey: target.id)
        metadataByID.removeValue(forKey: target.id)
        lock.unlock()

        return target
    }

    public func listIdentities() -> [SSHPublicIdentity] {
        listKeys().map { key in
            SSHPublicIdentity(keyBlob: key.publicKeyBlob, comment: "\(key.name)@enclave-ssh-queue")
        }
    }

    public func listKeys() -> [ManagedKeyMetadata] {
        lock.lock()
        let items = Array(metadataByID.values)
        lock.unlock()
        return items.sorted { $0.createdAt < $1.createdAt }
    }

    public func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata? {
        lock.lock()
        defer { lock.unlock() }
        return metadataByID.values.first { $0.publicKeyBlob == publicKeyBlob }
    }

    public func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        lock.lock()
        defer { lock.unlock() }

        guard let record = recordsByID[keyId] else {
            throw KeyStoreError.keyNotFound(keyId.uuidString)
        }
        guard let repData = Data(base64Encoded: record.enclaveDataRepresentationBase64) else {
            throw KeyStoreError.insecureFileOperation("손상된 Secure Enclave 핸들 데이터")
        }

        var context: LAContext?
        if record.requiresBiometry {
            guard let laToken = authToken as? LAContextAuthToken else {
                throw KeyStoreError.biometricTokenRequired
            }
            guard let activeContext = laToken.currentContext() else {
                throw KeyStoreError.biometricTokenInvalidated
            }
            context = activeContext
        }

        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: repData,
            authenticationContext: context
        )
        let signature = try privateKey.signature(for: payload)
        return try OpenSSHECDSA.encodeSignatureBlob(rawSignature64Bytes: signature.rawRepresentation)
    }

    public static func validateKeyName(_ name: String) throws {
        guard !name.isEmpty, name.count <= 64 else {
            throw KeyStoreError.invalidKeyName(name)
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        guard name.unicodeScalars.allSatisfy({ allowed.contains($0) }),
              !name.hasPrefix("."),
              !name.hasPrefix("-")
        else {
            throw KeyStoreError.invalidKeyName(name)
        }
    }

    public static func ensurePrivateDirectory(_ directory: URL) throws {
        let path = directory.path
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: path, isDirectory: &isDir) {
            guard isDir.boolValue else {
                throw KeyStoreError.insecureFileOperation("경로가 디렉터리가 아닙니다: \(path)")
            }
            let attrs = try FileManager.default.attributesOfItem(atPath: path)
            if let fileType = attrs[.type] as? FileAttributeType, fileType == .typeSymbolicLink {
                throw KeyStoreError.insecureFileOperation("심볼릭 링크 디렉터리는 허용하지 않습니다: \(path)")
            }
        } else {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }
        guard chmod(path, 0o700) == 0 else {
            throw KeyStoreError.insecureFileOperation("디렉터리 권한 0700 설정 실패: \(path)")
        }
    }

    public static func writePrivateFileAtomically(data: Data, to destination: URL) throws {
        let dir = destination.deletingLastPathComponent()
        let tempName = ".tmp-\(UUID().uuidString)"
        let tempURL = dir.appendingPathComponent(tempName)

        let fd = open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw KeyStoreError.insecureFileOperation("임시 파일 생성 실패: \(errno)")
        }

        var writeSucceeded = false
        defer {
            close(fd)
            if !writeSucceeded {
                unlink(tempURL.path)
            }
        }

        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var remaining = rawBuffer.count
            var offset = 0
            while remaining > 0 {
                let written = write(fd, base.advanced(by: offset), remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw KeyStoreError.insecureFileOperation("파일 쓰기 실패: \(errno)")
                }
                offset += written
                remaining -= written
            }
        }

        guard fsync(fd) == 0 else {
            throw KeyStoreError.insecureFileOperation("fsync 실패: \(errno)")
        }
        guard rename(tempURL.path, destination.path) == 0 else {
            throw KeyStoreError.insecureFileOperation("원자적 rename 실패: \(errno)")
        }
        writeSucceeded = true
    }
}
