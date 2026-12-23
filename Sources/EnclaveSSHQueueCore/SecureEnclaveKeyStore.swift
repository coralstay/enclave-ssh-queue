// ---
// title: SecureEnclaveKeyStore
// description: Apple Secure Enclave P-256 키 생성·영속화·조회·하드웨어 서명 저장소
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-23'
// ---
// [왜] 사람 키(human-auth-github·human-sign-git)와 AI 에이전트 키(ai-sign-antigravity·ai-sign-claude-code)를
//   Apple Secure Enclave 비추출 키로 생성·보관하고 정책별 서명과 0600/0700 원자 파일 저장을 보장해야 한다.
// [동작] LockedValueBox 기반으로 메모리 키 캐시를 표준 Sendable로 보호하고,
//   키 생성·이름 변경·삭제·조회·서명과 0700 디렉토리/0600 O_NOFOLLOW 원자 쓰기를 수행한다.
// [확인] 호스트 macOS 실측(SecureEnclave.isAvailable == true) 및 단위·종단간 테스트로 검증한다.
// [한계] dataRepresentation은 생성한 동일 Mac의 Secure Enclave UID에 묶여 있으므로 다른 기기로 이관할 수 없다.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

public final class SecureEnclaveKeyStore: HardwareKeySigner, Sendable {
    private struct KeyStoreState: Sendable {
        var recordsByID: [UUID: StoredEnclaveKeyRecord] = [:]
        var metadataByID: [UUID: ManagedKeyMetadata] = [:]
    }

    public static func defaultBaseDirectory() -> URL {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return appSupport.appendingPathComponent("enclave-ssh-queue", isDirectory: true)
    }

    public let baseDirectory: URL
    public let keysDirectory: URL
    private let stateBox = LockedValueBox(KeyStoreState())

    public init(baseDirectory: URL = SecureEnclaveKeyStore.defaultBaseDirectory()) throws {
        self.baseDirectory = baseDirectory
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
        var nextMetadata: [UUID: ManagedKeyMetadata] = [:]

        for url in contents where url.pathExtension == "json" {
            let data = try Data(contentsOf: url)
            let record = try decoder.decode(StoredEnclaveKeyRecord.self, from: data)
            let metadata = try record.toMetadata()
            nextRecords[record.id] = record
            nextMetadata[record.id] = metadata
        }

        let loadedRecords = nextRecords
        let loadedMetadata = nextMetadata
        stateBox.withLock { state in
            state.recordsByID = loadedRecords
            state.metadataByID = loadedMetadata
        }
    }

    public func createKey(
        name: String,
        approvalPolicy: KeyApprovalPolicy = .toggleClick
    ) throws -> ManagedKeyMetadata {
        try Self.validateKeyName(name)
        guard SecureEnclave.isAvailable else {
            throw KeyStoreError.secureEnclaveUnavailable
        }

        let isDuplicate = stateBox.withLock { state in
            state.recordsByID.values.contains { $0.name == name }
        }
        if isDuplicate {
            throw KeyStoreError.duplicateKeyName(name)
        }

        let accessControl = try createHardwareAccessControl(approvalPolicy: approvalPolicy)
        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)
        let publicKeyBlob = try OpenSSHECDSA.encodePublicKeyBlob(
            x963PublicKey: privateKey.publicKey.x963Representation
        )
        let openSSHLine = OpenSSHECDSA.formatAuthorizedKeyLine(
            publicKeyBlob: publicKeyBlob,
            comment: "\(name)@enclave-ssh-queue"
        )

        let record = StoredEnclaveKeyRecord(
            id: UUID(),
            name: name,
            approvalPolicy: approvalPolicy,
            publicKeyBlobBase64: publicKeyBlob.base64EncodedString(),
            publicKeyOpenSSH: openSSHLine,
            enclaveDataRepresentationBase64: privateKey.dataRepresentation.base64EncodedString(),
            createdAt: Date()
        )
        let metadata = try record.toMetadata()
        try persistKeyRecord(record)

        stateBox.withLock { state in
            state.recordsByID[record.id] = record
            state.metadataByID[record.id] = metadata
        }
        return metadata
    }

    public func renameKey(nameOrID: String, to newName: String) throws -> ManagedKeyMetadata {
        let trimmedNewName = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        try Self.validateKeyName(trimmedNewName)

        let lookupResult: Result<StoredEnclaveKeyRecord, KeyStoreError> = stateBox.withLock { state in
            guard let targetRecord = state.recordsByID.values.first(where: {
                $0.name == nameOrID || $0.id.uuidString.caseInsensitiveCompare(nameOrID) == .orderedSame
            }) else {
                return .failure(.keyNotFound(nameOrID))
            }
            if targetRecord.name != trimmedNewName,
               state.recordsByID.values.contains(where: { $0.id != targetRecord.id && $0.name == trimmedNewName })
            {
                return .failure(.duplicateKeyName(trimmedNewName))
            }
            return .success(targetRecord)
        }
        let existingRecord = try lookupResult.get()

        if existingRecord.name == trimmedNewName {
            return try existingRecord.toMetadata()
        }

        guard let publicKeyBlob = Data(base64Encoded: existingRecord.publicKeyBlobBase64) else {
            throw KeyStoreError.insecureFileOperation("손상된 공개키 Base64 데이터 (\(existingRecord.name))")
        }
        let updatedOpenSSHLine = OpenSSHECDSA.formatAuthorizedKeyLine(
            publicKeyBlob: publicKeyBlob,
            comment: "\(trimmedNewName)@enclave-ssh-queue"
        )
        let updatedRecord = StoredEnclaveKeyRecord(
            id: existingRecord.id,
            name: trimmedNewName,
            approvalPolicy: existingRecord.approvalPolicy,
            publicKeyBlobBase64: existingRecord.publicKeyBlobBase64,
            publicKeyOpenSSH: updatedOpenSSHLine,
            enclaveDataRepresentationBase64: existingRecord.enclaveDataRepresentationBase64,
            createdAt: existingRecord.createdAt
        )
        let updatedMetadata = try updatedRecord.toMetadata()
        try persistKeyRecord(updatedRecord)

        stateBox.withLock { state in
            state.recordsByID[updatedRecord.id] = updatedRecord
            state.metadataByID[updatedRecord.id] = updatedMetadata
        }
        return updatedMetadata
    }

    public func deleteKey(nameOrID: String) throws -> ManagedKeyMetadata {
        let matched = stateBox.withLock { state in
            state.metadataByID.values.first {
                $0.name == nameOrID || $0.id.uuidString.caseInsensitiveCompare(nameOrID) == .orderedSame
            }
        }
        guard let target = matched else {
            throw KeyStoreError.keyNotFound(nameOrID)
        }

        let fileURL = keysDirectory.appendingPathComponent("\(target.id.uuidString).json")
        if FileManager.default.fileExists(atPath: fileURL.path) {
            try FileManager.default.removeItem(at: fileURL)
        }

        stateBox.withLock { state in
            state.recordsByID.removeValue(forKey: target.id)
            state.metadataByID.removeValue(forKey: target.id)
        }
        return target
    }

    public func listIdentities() -> [SSHPublicIdentity] {
        listKeys().map { key in
            SSHPublicIdentity(keyBlob: key.publicKeyBlob, comment: "\(key.name)@enclave-ssh-queue")
        }
    }

    public func listKeys() -> [ManagedKeyMetadata] {
        let items = stateBox.withLock { Array($0.metadataByID.values) }
        return items.sorted { $0.createdAt < $1.createdAt }
    }

    public func lookupKey(publicKeyBlob: Data) -> ManagedKeyMetadata? {
        stateBox.withLock { state in
            state.metadataByID.values.first { $0.publicKeyBlob == publicKeyBlob }
        }
    }

    public func sign(keyId: UUID, payload: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        guard let record = stateBox.withLock({ $0.recordsByID[keyId] }) else {
            throw KeyStoreError.keyNotFound(keyId.uuidString)
        }
        guard let representationData = Data(base64Encoded: record.enclaveDataRepresentationBase64) else {
            throw KeyStoreError.insecureFileOperation("손상된 Secure Enclave 핸들 데이터")
        }

        let context = try resolveSigningContext(policy: record.approvalPolicy, authToken: authToken)
        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: representationData,
            authenticationContext: context
        )
        let signature = try privateKey.signature(for: payload)
        return try OpenSSHECDSA.encodeSignatureBlob(rawSignature64Bytes: signature.rawRepresentation)
    }

    public static func validateKeyName(_ name: String) throws {
        guard !name.isEmpty, name.count <= 64 else {
            throw KeyStoreError.invalidKeyName(name)
        }
        let allowed = CharacterSet(
            charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        )
        guard name.unicodeScalars.allSatisfy({ allowed.contains($0) }),
              !name.hasPrefix("."),
              !name.hasPrefix("-")
        else {
            throw KeyStoreError.invalidKeyName(name)
        }
    }

    public static func ensurePrivateDirectory(_ directory: URL) throws {
        let path = directory.path
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) {
            guard isDirectory.boolValue else {
                throw KeyStoreError.insecureFileOperation("경로가 디렉터리가 아닙니다: \(path)")
            }
            let attributes = try FileManager.default.attributesOfItem(atPath: path)
            if let fileType = attributes[.type] as? FileAttributeType, fileType == .typeSymbolicLink {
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
        let directory = destination.deletingLastPathComponent()
        let tempURL = directory.appendingPathComponent(".tmp-\(UUID().uuidString)")
        let fileDescriptor = open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fileDescriptor >= 0 else {
            throw KeyStoreError.insecureFileOperation("임시 파일 생성 실패: \(errno)")
        }

        var writeSucceeded = false
        defer {
            close(fileDescriptor)
            if !writeSucceeded {
                unlink(tempURL.path)
            }
        }

        try writeAllPrivateBytes(data, toFileDescriptor: fileDescriptor)
        guard fsync(fileDescriptor) == 0 else {
            throw KeyStoreError.insecureFileOperation("fsync 실패: \(errno)")
        }
        guard rename(tempURL.path, destination.path) == 0 else {
            throw KeyStoreError.insecureFileOperation("원자적 rename 실패: \(errno)")
        }
        writeSucceeded = true
    }

    private func createHardwareAccessControl(approvalPolicy: KeyApprovalPolicy) throws -> SecAccessControl {
        let flags: SecAccessControlCreateFlags = approvalPolicy.requiresHardwareBiometryACL
            ? [.privateKeyUsage, .biometryCurrentSet]
            : [.privateKeyUsage]
        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &cfError
        ) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "unknown"
            throw KeyStoreError.accessControlCreationFailed(detail)
        }
        return accessControl
    }

    private func persistKeyRecord(_ record: StoredEnclaveKeyRecord) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let encoded = try encoder.encode(record)
        let targetURL = keysDirectory.appendingPathComponent("\(record.id.uuidString).json")
        try Self.writePrivateFileAtomically(data: encoded, to: targetURL)
    }

    private func resolveSigningContext(
        policy: KeyApprovalPolicy,
        authToken: (any AuthSessionToken)?
    ) throws -> LAContext? {
        switch policy {
        case .autoSign:
            return nil
        case .toggleClick:
            guard let laToken = authToken as? LAContextAuthToken else {
                throw KeyStoreError.biometricTokenRequired
            }
            guard laToken.isValid else {
                throw KeyStoreError.biometricTokenInvalidated
            }
            return nil
        case .biometryTimed:
            guard let laToken = authToken as? LAContextAuthToken else {
                throw KeyStoreError.biometricTokenRequired
            }
            guard let activeContext = laToken.currentContext() else {
                throw KeyStoreError.biometricTokenInvalidated
            }
            return activeContext
        }
    }

    private static func writeAllPrivateBytes(_ data: Data, toFileDescriptor fileDescriptor: Int32) throws {
        guard UnixDomainSocketSupport.writeAll(fd: fileDescriptor, data: data) else {
            throw KeyStoreError.insecureFileOperation("파일 쓰기 실패: \(errno)")
        }
    }
}
