// ---
// title: SSHWireFormat
// description: OpenSSH 바이너리 와이어 인코더·디코더 및 ECDSA P-256 공개키·서명·SHA256 지문 직렬화 순수 코어
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] Apple CryptoKit의 X9.63 공개키와 raw(r||s) 서명을 OpenSSH 에이전트 프로토콜과 ssh-keygen이 이해하는
//   ecdsa-sha2-nistp256 공개키 블롭·mpint 서명 블롭으로 정확히 변환해야 한다.
// [동작] SSHBufferWriter·SSHBufferReader로 빅엔디안 경계 검증 직렬화를 수행하고 OpenSSHECDSA로 공개키·서명·지문을 인코딩한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 mpint 경계값, 공개키 인코딩, 실물 ssh-keygen -Y verify 검증으로 확인한다.
// [한계] Apple Secure Enclave가 지원하는 NIST P-256(ecdsa-sha2-nistp256) 곡선만 인코딩하며 Ed25519·RSA는 범위 밖이다.

import CryptoKit
import Foundation

public enum SSHWireError: Error, Equatable, Sendable {
    case truncatedInput
    case invalidUTF8
    case lengthOverflow(Int)
    case invalidX963PublicKey(Int)
    case invalidRawECDSASignature(Int)
}

public struct SSHBufferWriter: Sendable {
    public private(set) var data = Data()

    public init() {}

    public mutating func writeUInt8(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeUInt32(_ value: UInt32) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { bytes in
            data.append(contentsOf: bytes)
        }
    }

    public mutating func writeBytes(_ bytes: Data) throws {
        guard bytes.count <= Int(UInt32.max) else {
            throw SSHWireError.lengthOverflow(bytes.count)
        }
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    public mutating func writeString(_ text: String) throws {
        try writeBytes(Data(text.utf8))
    }

    /// RFC 4251 §5 mpint encoding for an unsigned big-endian integer.
    public mutating func writeUnsignedMPInt(_ bigEndianMagnitude: Data) throws {
        let trimmed = bigEndianMagnitude.drop(while: { $0 == 0 })
        guard let firstByte = trimmed.first else {
            writeUInt32(0)
            return
        }
        var encoded = Data()
        if (firstByte & 0x80) != 0 {
            encoded.append(0x00)
        }
        encoded.append(contentsOf: trimmed)
        try writeBytes(encoded)
    }
}

public struct SSHBufferReader: Sendable {
    private let bytes: [UInt8]
    private var offset: Int = 0

    public init(_ data: Data) {
        self.bytes = Array(data)
    }

    public var remainingCount: Int {
        bytes.count - offset
    }

    public var isAtEnd: Bool {
        offset == bytes.count
    }

    public mutating func readUInt8() throws -> UInt8 {
        guard remainingCount >= 1 else {
            throw SSHWireError.truncatedInput
        }
        let value = bytes[offset]
        offset += 1
        return value
    }

    public mutating func readUInt32() throws -> UInt32 {
        guard remainingCount >= 4 else {
            throw SSHWireError.truncatedInput
        }
        let b0 = UInt32(bytes[offset]) << 24
        let b1 = UInt32(bytes[offset + 1]) << 16
        let b2 = UInt32(bytes[offset + 2]) << 8
        let b3 = UInt32(bytes[offset + 3])
        offset += 4
        return b0 | b1 | b2 | b3
    }

    public mutating func readBytes() throws -> Data {
        let length = Int(try readUInt32())
        guard length >= 0, remainingCount >= length else {
            throw SSHWireError.truncatedInput
        }
        let slice = Data(bytes[offset ..< (offset + length)])
        offset += length
        return slice
    }

    public mutating func readString() throws -> String {
        let raw = try readBytes()
        guard let text = String(data: raw, encoding: .utf8) else {
            throw SSHWireError.invalidUTF8
        }
        return text
    }

    public mutating func readFixedBytes(_ count: Int) throws -> Data {
        guard count >= 0, remainingCount >= count else {
            throw SSHWireError.truncatedInput
        }
        let slice = Data(bytes[offset ..< (offset + count)])
        offset += count
        return slice
    }
}

public enum OpenSSHECDSA {
    public static let keyType = "ecdsa-sha2-nistp256"
    public static let curveIdentifier = "nistp256"

    /// Encodes a 65-byte uncompressed ANSI X9.63 P-256 public key into an OpenSSH key blob.
    public static func encodePublicKeyBlob(x963PublicKey: Data) throws -> Data {
        guard x963PublicKey.count == 65, x963PublicKey.first == 0x04 else {
            throw SSHWireError.invalidX963PublicKey(x963PublicKey.count)
        }
        var writer = SSHBufferWriter()
        try writer.writeString(keyType)
        try writer.writeString(curveIdentifier)
        try writer.writeBytes(x963PublicKey)
        return writer.data
    }

    /// Formats an OpenSSH `.pub` line (`ecdsa-sha2-nistp256 <base64> <comment>`).
    public static func formatAuthorizedKeyLine(publicKeyBlob: Data, comment: String) -> String {
        let sanitizedComment = comment
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
            .trimmingCharacters(in: .whitespaces)
        let encoded = publicKeyBlob.base64EncodedString()
        if sanitizedComment.isEmpty {
            return "\(keyType) \(encoded)"
        }
        return "\(keyType) \(encoded) \(sanitizedComment)"
    }

    /// Computes OpenSSH-style `SHA256:<base64-without-padding>` fingerprint.
    public static func fingerprintSHA256(publicKeyBlob: Data) -> String {
        let digest = Data(SHA256.hash(data: publicKeyBlob))
        let unpadded = digest.base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(unpadded)"
    }

    /// Encodes a 64-byte raw P-256 signature (`r || s`) into an OpenSSH ECDSA signature blob.
    public static func encodeSignatureBlob(rawSignature64Bytes: Data) throws -> Data {
        guard rawSignature64Bytes.count == 64 else {
            throw SSHWireError.invalidRawECDSASignature(rawSignature64Bytes.count)
        }
        let rBytes = Data(rawSignature64Bytes.prefix(32))
        let sBytes = Data(rawSignature64Bytes.suffix(32))

        var inner = SSHBufferWriter()
        try inner.writeUnsignedMPInt(rBytes)
        try inner.writeUnsignedMPInt(sBytes)

        var outer = SSHBufferWriter()
        try outer.writeString(keyType)
        try outer.writeBytes(inner.data)
        return outer.data
    }
}
