// ---
// title: SSHWireAndFramingTests
// description: OpenSSH mpint·공개키·서명 인코딩, 1바이트/4바이트 분할 프레임 조립, 페이로드 요약 단위 테스트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] OpenSSH 바이너리 직렬화 오류나 short read 프레임 절단 버그를 배포 전에 결정론적 단위 테스트로 차단해야 한다.
// [동작] 경계값 mpint, 1바이트·4+N 분할 전송, 다중 프레임, 크기 초과 거부, SSHSIG/userauth 요약 파서를 검증한다.
// [확인] swift test 로 전수 통과를 확인한다.
// [한계] 실제 macOS OpenSSH 바이너리 상호운용 검증은 EndToEndOpenSSHAgentTests에서 수행한다.

import CryptoKit
import EnclaveSSHQueueCore
import Foundation
import Testing

@Suite("SSH Wire Format & Framing")
struct SSHWireAndFramingTests {
    @Test("Unsigned mpint encoding handles zero, high-bit padding, and leading zero stripping")
    func unsignedMPIntEncodingEdgeCases() throws {
        var w0 = SSHBufferWriter()
        try w0.writeUnsignedMPInt(Data([0x00, 0x00, 0x00]))
        #expect(w0.data == Data([0x00, 0x00, 0x00, 0x00]))

        var w1 = SSHBufferWriter()
        try w1.writeUnsignedMPInt(Data([0x00, 0x80, 0x01]))
        #expect(w1.data == Data([0x00, 0x00, 0x00, 0x03, 0x00, 0x80, 0x01]))

        var w2 = SSHBufferWriter()
        try w2.writeUnsignedMPInt(Data([0x00, 0x00, 0x7F, 0xAB]))
        #expect(w2.data == Data([0x00, 0x00, 0x00, 0x02, 0x7F, 0xAB]))
    }

    @Test("OpenSSH ECDSA public key blob, authorized key line, and SHA256 fingerprint")
    func openSSHECDSAPublicKeyValidationAndFingerprint() throws {
        let softwareKey = P256.Signing.PrivateKey()
        let blob = try OpenSSHECDSA.encodePublicKeyBlob(
            x963PublicKey: softwareKey.publicKey.x963Representation
        )
        let line = OpenSSHECDSA.formatAuthorizedKeyLine(publicKeyBlob: blob, comment: "test-key")
        #expect(line.hasPrefix("ecdsa-sha2-nistp256 AAAA"))
        #expect(line.hasSuffix(" test-key"))

        let fp = OpenSSHECDSA.fingerprintSHA256(publicKeyBlob: blob)
        #expect(fp.hasPrefix("SHA256:"))
        #expect(!fp.contains("="))

        #expect(throws: SSHWireError.invalidX963PublicKey(2)) {
            _ = try OpenSSHECDSA.encodePublicKeyBlob(x963PublicKey: Data([0x04, 0x01]))
        }
    }

    @Test("FrameBuffer reassembles 1-byte and 4-byte short-read split streams")
    func frameBufferHandlesOneByteAndFourByteShortReadSplits() throws {
        let payloadA = Data([SSHAgentOpcode.requestIdentities.rawValue])
        let payloadB = Data([SSHAgentOpcode.signRequest.rawValue, 1, 2, 3, 4, 5, 6, 7])
        let framedA = try SSHAgentFrameBuffer.encodeFrame(payloadA)
        let framedB = try SSHAgentFrameBuffer.encodeFrame(payloadB)

        var buf1 = SSHAgentFrameBuffer()
        var decoded: [Data] = []
        for byte in framedA + framedB {
            try buf1.append(Data([byte]))
            while let frame = try buf1.nextFrame() {
                decoded.append(frame)
            }
        }
        #expect(decoded == [payloadA, payloadB])
        #expect(buf1.bufferedBytes == 0)

        var buf2 = SSHAgentFrameBuffer()
        try buf2.append(Data(framedB.prefix(4)))
        #expect(try buf2.nextFrame() == nil)
        try buf2.append(Data(framedB.dropFirst(4)))
        #expect(try buf2.nextFrame() == payloadB)
    }

    @Test("FrameBuffer rejects empty and oversized frames")
    func frameBufferRejectsZeroLengthAndOversizedFrames() throws {
        var zeroBuf = SSHAgentFrameBuffer()
        try zeroBuf.append(Data([0x00, 0x00, 0x00, 0x00]))
        #expect(throws: SSHAgentFramingError.emptyFrame) {
            _ = try zeroBuf.nextFrame()
        }

        var bigBuf = SSHAgentFrameBuffer(maxFrameBytes: 64, maxBufferBytes: 128)
        try bigBuf.append(Data([0x00, 0x00, 0x00, 0x41]))
        #expect(throws: SSHAgentFramingError.frameTooLarge(65)) {
            _ = try bigBuf.nextFrame()
        }
    }

    @Test("PayloadInspector classifies SSHSIG, SSH userauth, and unknown payloads")
    func payloadInspectorClassifiesSSHSigAndUserAuth() throws {
        var rawSSHSig = Data("SSHSIG".utf8)
        var tail = SSHBufferWriter()
        try tail.writeString("git")
        try tail.writeBytes(Data())
        try tail.writeString("sha512")
        try tail.writeBytes(Data(repeating: 0xAB, count: 64))
        rawSSHSig.append(tail.data)
        #expect(
            SSHPayloadInspector.inspect(rawSSHSig)
                == .gitOrSSHSig(namespace: "git", hashAlgorithm: "sha512")
        )

        var auth = SSHBufferWriter()
        try auth.writeBytes(Data(repeating: 0x11, count: 32))
        auth.writeUInt8(50)
        try auth.writeString("git")
        try auth.writeString("ssh-connection")
        try auth.writeString("publickey")
        auth.writeUInt8(1)
        try auth.writeString("ecdsa-sha2-nistp256")
        try auth.writeBytes(Data([0x01, 0x02]))
        #expect(
            SSHPayloadInspector.inspect(auth.data)
                == .sshUserAuth(username: "git", service: "ssh-connection", algorithm: "ecdsa-sha2-nistp256")
        )

        #expect(SSHPayloadInspector.inspect(Data([0xFF, 0xEE])) == .unknown(byteCount: 2))
    }
}
