// ---
// title: IdentityManagedBlockHelpers
// description: 신원 적용(.pub·allowed_signers·ssh_config·human-signers) 및 마커 블록 원자 파일 갱신 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] IdentityManager의 키 생성·파일 동기화·마커 블록 편집·원자적 POSIX 파일 쓰기 로직을
//   프로파일 검증 및 상태 조회 로직과 분리해 파일 크기와 책임을 단순화한다.
// [동작] 기존 사용자 설정 줄을 보존한 채 관리 마커 블록만 바이트 멱등하게 갱신하고 O_NOFOLLOW 원자 교체로 저장한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/IdentityAndReasonContextTests.swift의 바이트 멱등성·구 키 보존 테스트로 검증한다.
// [한계] POSIX 파일 권한(chmod·rename·O_NOFOLLOW)이 지원되는 로컬 파일시스템을 전제로 한다.

import Darwin
import Foundation

extension IdentityManager {
    internal struct ProvisionedKeysOutcome {
        let createdKeys: [String]
        let existingKeys: [String]
        let warnings: [String]
        let resolvedMetadata: [String: ManagedKeyMetadata]
    }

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
        let trailingNewlineText = cleaned.hasSuffix("\n") ? cleaned : (cleaned + "\n")
        return trailingNewlineText + block
    }

    public func removeManagedBlock(from text: String, beginMarker: String, endMarker: String) -> String {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var preservedLines: [String] = []
        var isSkipping = false
        for line in lines {
            if line.trimmingCharacters(in: .whitespaces) == beginMarker {
                isSkipping = true
                continue
            }
            if isSkipping {
                if line.trimmingCharacters(in: .whitespaces) == endMarker {
                    isSkipping = false
                }
                continue
            }
            preservedLines.append(line)
        }
        while let lastLine = preservedLines.last, lastLine.isEmpty {
            preservedLines.removeLast()
        }
        return preservedLines.isEmpty ? "" : (preservedLines.joined(separator: "\n") + "\n")
    }

    internal func provisionMissingKeys(
        profile: IdentityProfile,
        keyStore: any IdentityKeyProvisioning,
        dryRun: Bool
    ) throws -> ProvisionedKeysOutcome {
        let existingByName = Dictionary(uniqueKeysWithValues: keyStore.listKeys().map { ($0.name, $0) })
        var createdKeys: [String] = []
        var existingKeys: [String] = []
        var warnings: [String] = []
        var resolvedMetadata = existingByName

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
                    let created = try keyStore.createKey(name: spec.name, approvalPolicy: spec.policy)
                    resolvedMetadata[spec.name] = created
                }
            }
        }
        return ProvisionedKeysOutcome(
            createdKeys: createdKeys,
            existingKeys: existingKeys,
            warnings: warnings,
            resolvedMetadata: resolvedMetadata
        )
    }

    internal func exportPublicKeyFiles(
        profile: IdentityProfile,
        resolvedMetadata: [String: ManagedKeyMetadata],
        dryRun: Bool,
        updatedFiles: inout [String],
        unchangedFiles: inout [String]
    ) throws -> [String] {
        let sshDirectory = resolvePath(profile.sshDirectory)
        var exportedPaths: [String] = []
        for spec in profile.identities {
            let pubURL = sshDirectory.appendingPathComponent(spec.publicKeyFilename)
            exportedPaths.append(pubURL.path)
            guard let metadata = resolvedMetadata[spec.name] else { continue }
            let desiredText = metadata.publicKeyOpenSSH + "\n"
            let changed = try writeTextIfChanged(desiredText, to: pubURL, mode: 0o644, dirMode: 0o700, dryRun: dryRun)
            if changed {
                updatedFiles.append(pubURL.path)
            } else {
                unchangedFiles.append(pubURL.path)
            }
        }
        return exportedPaths
    }

    internal func syncAllowedSignersFile(
        profile: IdentityProfile,
        resolvedMetadata: [String: ManagedKeyMetadata],
        dryRun: Bool,
        now: Date,
        updatedFiles: inout [String],
        unchangedFiles: inout [String]
    ) throws {
        let allowedSignersURL = resolvePath(profile.allowedSignersPath)
        let existingText = (try? String(contentsOf: allowedSignersURL, encoding: .utf8)) ?? ""
        let nonManagedText = removeManagedBlock(
            from: existingText,
            beginMarker: Self.allowedSignersBegin,
            endMarker: Self.allowedSignersEnd
        )
        let nonManagedKeys = extractPublicKeyFields(from: nonManagedText)

        let dateFormatter = DateFormatter()
        dateFormatter.locale = Locale(identifier: "en_US_POSIX")
        dateFormatter.timeZone = TimeZone(secondsFromGMT: 0)
        dateFormatter.dateFormat = "yyyyMMdd"

        var signerLines: [String] = []
        for spec in profile.identities where spec.role.isSigning {
            guard let principal = spec.principal, let metadata = resolvedMetadata[spec.name] else { continue }
            let parts = metadata.publicKeyOpenSSH.split(separator: " ")
            guard parts.count >= 2 else { continue }
            let keyType = String(parts[0])
            let keyBase64 = String(parts[1])
            if nonManagedKeys.contains("\(principal)|\(keyBase64)") { continue }

            if let preservedLine = findExistingManagedLine(
                in: existingText,
                beginMarker: Self.allowedSignersBegin,
                endMarker: Self.allowedSignersEnd,
                principal: principal,
                keyBase64: keyBase64
            ) {
                signerLines.append(preservedLine)
            } else {
                let validAfter = dateFormatter.string(from: now)
                let expiryDate = Calendar(identifier: .gregorian)
                    .date(byAdding: .day, value: max(1, spec.validDays), to: now) ?? now
                let validBefore = dateFormatter.string(from: expiryDate)
                signerLines.append(
                    "\(principal) valid-after=\"\(validAfter)\",valid-before=\"\(validBefore)\",namespaces=\"git\" \(keyType) \(keyBase64)"
                )
            }
        }

        let mergedAllowed = upsertManagedBlock(
            in: existingText,
            beginMarker: Self.allowedSignersBegin,
            endMarker: Self.allowedSignersEnd,
            bodyLines: signerLines
        )
        if try writeTextIfChanged(mergedAllowed, to: allowedSignersURL, mode: 0o644, dirMode: 0o700, dryRun: dryRun) {
            updatedFiles.append(allowedSignersURL.path)
        } else {
            unchangedFiles.append(allowedSignersURL.path)
        }
    }

    internal func syncSSHConfigFile(
        profile: IdentityProfile,
        dryRun: Bool,
        updatedFiles: inout [String],
        unchangedFiles: inout [String]
    ) throws {
        guard let authSpec = profile.identities.first(where: { $0.role == .humanAuth }) else { return }
        let sshConfigURL = resolvePath(profile.sshConfigPath)
        let existingSSHConfig = (try? String(contentsOf: sshConfigURL, encoding: .utf8)) ?? ""
        let pubPathDisplay = "\(profile.sshDirectory)/\(authSpec.publicKeyFilename)"
        let blockLines = [
            "Host \(profile.sshHostAlias)",
            "  HostName \(profile.sshHostName)",
            "  User \(profile.sshUser)",
            "  IdentityAgent \"\(socketURL.path)\"",
            "  IdentityFile \(pubPathDisplay)",
            "  IdentitiesOnly yes",
        ]
        let mergedConfig = upsertManagedBlock(
            in: existingSSHConfig,
            beginMarker: Self.sshConfigBegin,
            endMarker: Self.sshConfigEnd,
            bodyLines: blockLines
        )
        if try writeTextIfChanged(mergedConfig, to: sshConfigURL, mode: 0o600, dirMode: 0o700, dryRun: dryRun) {
            updatedFiles.append(sshConfigURL.path)
        } else {
            unchangedFiles.append(sshConfigURL.path)
        }
    }

    internal func syncHumanSignersFile(
        profile: IdentityProfile,
        resolvedMetadata: [String: ManagedKeyMetadata],
        dryRun: Bool,
        updatedFiles: inout [String],
        unchangedFiles: inout [String]
    ) throws {
        guard let humanSignersRaw = profile.humanSignersPath, !humanSignersRaw.isEmpty else { return }
        let humanSignersURL = resolvePath(humanSignersRaw)
        let existingText = (try? String(contentsOf: humanSignersURL, encoding: .utf8)) ?? ""
        var lines = existingText
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
        for spec in profile.identities where spec.role == .humanSigning {
            if let metadata = resolvedMetadata[spec.name], !lines.contains(metadata.fingerprint) {
                lines.append(metadata.fingerprint)
            }
        }
        let renderedText = lines.isEmpty ? "" : (lines.joined(separator: "\n") + "\n")
        if try writeTextIfChanged(renderedText, to: humanSignersURL, mode: 0o600, dirMode: 0o700, dryRun: dryRun) {
            updatedFiles.append(humanSignersURL.path)
        } else {
            unchangedFiles.append(humanSignersURL.path)
        }
    }

    internal func findExistingManagedLine(
        in text: String,
        beginMarker: String,
        endMarker: String,
        principal: String,
        keyBase64: String
    ) -> String? {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var isInside = false
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == beginMarker {
                isInside = true
                continue
            }
            if trimmed == endMarker {
                isInside = false
                continue
            }
            guard isInside else { continue }
            let parts = trimmed.split(separator: " ").map(String.init)
            if parts.first == principal && parts.contains(keyBase64) {
                return trimmed
            }
        }
        return nil
    }

    internal func extractPublicKeyFields(from allowedSignersText: String) -> Set<String> {
        var keyFields: Set<String> = []
        for rawLine in allowedSignersText.split(separator: "\n", omittingEmptySubsequences: true) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let tokens = trimmed.split(separator: " ").map(String.init)
            guard tokens.count >= 3 else { continue }
            let principal = tokens[0]
            for index in 1..<(tokens.count - 1) {
                let token = tokens[index]
                if token.hasPrefix("ecdsa-sha2-") || token.hasPrefix("ssh-") || token.hasPrefix("sk-") {
                    keyFields.insert("\(principal)|\(tokens[index + 1])")
                    break
                }
            }
        }
        return keyFields
    }

    internal func writeTextIfChanged(
        _ content: String,
        to url: URL,
        mode: mode_t,
        dirMode: mode_t,
        dryRun: Bool
    ) throws -> Bool {
        if (try? String(contentsOf: url, encoding: .utf8)) == content {
            return false
        }
        if !dryRun {
            try writeAtomically(data: Data(content.utf8), to: url, mode: mode, dirMode: dirMode)
        }
        return true
    }

    internal func writeAtomically(data: Data, to url: URL, mode: mode_t, dirMode: mode_t) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        chmod(directory.path, dirMode)
        let tempURL = directory.appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
        let fileDescriptor = open(tempURL.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, mode)
        guard fileDescriptor >= 0 else {
            throw IdentityManagerError.ioFailure("임시 파일 생성 실패: \(tempURL.path) (errno=\(errno))")
        }
        var writeSucceeded = true
        data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let bytesWritten = write(fileDescriptor, baseAddress.advanced(by: offset), data.count - offset)
                if bytesWritten <= 0 {
                    writeSucceeded = false
                    break
                }
                offset += bytesWritten
            }
        }
        let closeStatus = close(fileDescriptor)
        guard writeSucceeded && closeStatus == 0 else {
            unlink(tempURL.path)
            throw IdentityManagerError.ioFailure("파일 쓰기 실패: \(url.path)")
        }
        chmod(tempURL.path, mode)
        guard rename(tempURL.path, url.path) == 0 else {
            unlink(tempURL.path)
            throw IdentityManagerError.ioFailure("원자 교체 실패: \(url.path) (errno=\(errno))")
        }
    }
}
