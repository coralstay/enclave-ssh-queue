// ---
// title: RemoteGitOperationClassifier
// description: 원격 Git 명령 읽기(fetch/pull) 대 쓰기(push) 구분 및 고위험 푸시(--force/태그/보호 브랜치/삭제) 순수 분류기
// authors: [coralstay, ai-antigravity]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-24'
// updated_date: '2026-12-24'
// ---
// [왜] 승인 대기 카드에서 단순 원격 읽기(fetch/pull)와 일반 쓰기(push), 강제 푸시·보호 브랜치 직접 푸시·
//   태그·원격 삭제 같은 고위험 푸시를 한눈에 구분해 승인 판단 인지 부하와 실수 위험을 줄인다.
// [동작] ssh-gate 원격 명령(git-upload-pack/git-receive-pack)과 부모 git 프로세스 인자를 순수 함수로 분석해
//   방향 배지(읽기/쓰기/고위험 푸시)와 위험 사유 목록을 반환한다. 승인 정책 자체는 완화하지 않는다.
// [확인] Tests/EnclaveSSHQueueCoreTests/QueuePolicyBlastAndStressTests.swift의 전 조합 단위 테스트로 검증한다.
// [한계] 커널 인자 문자열 기반 정적 분류이며 원격 서버측 브랜치 보호 규칙이나 커스텀 Git 별칭 내부 인자는 판별하지 못한다.

import Foundation

public enum RemoteGitOperationKind: Equatable, Sendable {
    case readOnlySync
    case writePush
    case highRiskPush(reasons: [String])
    case other
}

public struct RemoteGitOperationAssessment: Equatable, Sendable {
    public let kind: RemoteGitOperationKind

    public init(kind: RemoteGitOperationKind) {
        self.kind = kind
    }

    public var isReadOnly: Bool {
        kind == .readOnlySync
    }

    public var isWritePush: Bool {
        switch kind {
        case .writePush, .highRiskPush:
            return true
        case .readOnlySync, .other:
            return false
        }
    }

    public var isHighRisk: Bool {
        if case .highRiskPush = kind { return true }
        return false
    }

    public var riskReasons: [String] {
        if case let .highRiskPush(reasons) = kind {
            return reasons
        }
        return []
    }

    public var directionBadgeTitle: String? {
        switch kind {
        case .readOnlySync:
            return "읽기 · 동기화"
        case .writePush:
            return "쓰기 · 푸시"
        case .highRiskPush:
            return "고위험 푸시"
        case .other:
            return nil
        }
    }

    public var warningSummary: String? {
        guard case let .highRiskPush(reasons) = kind, !reasons.isEmpty else {
            return nil
        }
        return "고위험 푸시: " + reasons.joined(separator: " · ")
    }
}

public enum RemoteGitOperationClassifier {
    private static let protectedBranchNames: Set<String> = [
        "main",
        "master",
        "production",
        "prod",
        "release",
    ]

    private static let globalGitOptionsWithArgument: Set<String> = [
        "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
    ]

    private static let pushOptionsWithArgument: Set<String> = [
        "-o", "--push-option", "--repo", "--receive-pack", "--exec", "--force-with-lease",
    ]

    public static func classify(
        payloadSummary: SSHSignPayloadSummary,
        commandSummary: String,
        gitBranch: String = ""
    ) -> RemoteGitOperationAssessment {
        switch payloadSummary {
        case .gitOrSSHSig:
            // Commit/tag signing is local SSHSIG, not a remote push/fetch operation.
            return RemoteGitOperationAssessment(kind: .other)
        case let .preConnectGate(_, remoteCommand):
            return classifyRemoteOperation(
                remoteCommand: remoteCommand,
                commandSummary: commandSummary,
                gitBranch: gitBranch
            )
        case .sshUserAuth, .unknown:
            guard !commandSummary.isEmpty else {
                return RemoteGitOperationAssessment(kind: .other)
            }
            return classifyRemoteOperation(
                remoteCommand: "",
                commandSummary: commandSummary,
                gitBranch: gitBranch
            )
        }
    }

    private static func classifyRemoteOperation(
        remoteCommand: String,
        commandSummary: String,
        gitBranch: String
    ) -> RemoteGitOperationAssessment {
        let lowerRemoteCommand = remoteCommand.lowercased()
        let isRemoteReceivePack = lowerRemoteCommand.contains("git-receive-pack")
        let isRemoteUploadPack = lowerRemoteCommand.contains("git-upload-pack")
            || lowerRemoteCommand.contains("git-upload-archive")

        let tokens = tokenizeShellArguments(commandSummary)
        let subcommandInfo = extractGitSubcommandAndArgs(from: tokens)

        if isRemoteReceivePack || subcommandInfo?.subcommand == "push" {
            let pushArgs = subcommandInfo?.subcommand == "push" ? (subcommandInfo?.arguments ?? []) : []
            let riskReasons = detectHighRiskPushReasons(pushArguments: pushArgs, currentBranch: gitBranch)
            if !riskReasons.isEmpty {
                return RemoteGitOperationAssessment(kind: .highRiskPush(reasons: riskReasons))
            }
            return RemoteGitOperationAssessment(kind: .writePush)
        }

        if isRemoteUploadPack || PeerProcessInspector.isReadOnlyRemoteGitCommand(commandSummary) {
            return RemoteGitOperationAssessment(kind: .readOnlySync)
        }

        return RemoteGitOperationAssessment(kind: .other)
    }

    private static func detectHighRiskPushReasons(
        pushArguments: [String],
        currentBranch: String
    ) -> [String] {
        var reasons: [String] = []
        var hasForceFlag = false
        var hasTagPush = false
        var hasDeleteFlag = false
        var hasAllOrMirrorFlag = false
        var positionalArguments: [String] = []

        var index = 0
        var isAfterEndOfOptions = false
        while index < pushArguments.count {
            let token = pushArguments[index]
            if !isAfterEndOfOptions {
                if token == "--" {
                    isAfterEndOfOptions = true
                    index += 1
                    continue
                }
                if token == "-f"
                    || token == "--force"
                    || token == "--force-if-includes"
                    || token == "--force-with-lease"
                    || token.hasPrefix("--force-with-lease=")
                {
                    hasForceFlag = true
                    index += 1
                    continue
                }
                if token == "--tags" || token == "--follow-tags" {
                    hasTagPush = true
                    index += 1
                    continue
                }
                if token == "-d" || token == "--delete" {
                    hasDeleteFlag = true
                    index += 1
                    continue
                }
                if token == "--all" || token == "--mirror" {
                    hasAllOrMirrorFlag = true
                    index += 1
                    continue
                }
                if pushOptionsWithArgument.contains(token) {
                    index += 2
                    continue
                }
                if token.hasPrefix("-") {
                    index += 1
                    continue
                }
            }
            positionalArguments.append(token)
            index += 1
        }

        // First positional is remote name (e.g. origin); remaining positionals are refspecs.
        let refspecs = positionalArguments.count > 1 ? Array(positionalArguments.dropFirst()) : []
        var matchedProtectedBranches: [String] = []

        var refspecIndex = 0
        while refspecIndex < refspecs.count {
            let refspec = refspecs[refspecIndex]
            if refspec == "tag" {
                hasTagPush = true
                refspecIndex += 2
                continue
            }
            if refspec.hasPrefix("+") {
                hasForceFlag = true
            }
            if refspec.hasPrefix(":") {
                hasDeleteFlag = true
            }
            let normalizedRefspec = refspec.hasPrefix("+") ? String(refspec.dropFirst()) : refspec
            let destinationRef: String
            if let colonIndex = normalizedRefspec.firstIndex(of: ":") {
                destinationRef = String(normalizedRefspec[normalizedRefspec.index(after: colonIndex)...])
            } else {
                destinationRef = normalizedRefspec
            }

            if isTagReference(destinationRef) {
                hasTagPush = true
            }
            if let protectedBranch = matchedProtectedBranchName(for: destinationRef) {
                if !matchedProtectedBranches.contains(protectedBranch) {
                    matchedProtectedBranches.append(protectedBranch)
                }
            }
            refspecIndex += 1
        }

        if refspecs.isEmpty,
           let protectedCurrentBranch = matchedProtectedBranchName(for: currentBranch)
        {
            matchedProtectedBranches.append(protectedCurrentBranch)
        }

        if hasForceFlag {
            reasons.append("강제 푸시(--force)")
        }
        if hasDeleteFlag {
            reasons.append("원격 삭제(--delete)")
        }
        if hasTagPush {
            reasons.append("태그 푸시(--tags)")
        }
        if hasAllOrMirrorFlag {
            reasons.append("전체 브랜치 푸시(--all/--mirror)")
        }
        for branchName in matchedProtectedBranches {
            reasons.append("보호 브랜치(\(branchName))")
        }
        return reasons
    }

    private static func isTagReference(_ reference: String) -> Bool {
        if reference.hasPrefix("refs/tags/") {
            return true
        }
        let lower = reference.lowercased()
        guard lower.hasPrefix("v"), lower.count >= 2 else { return false }
        let secondCharacter = lower[lower.index(after: lower.startIndex)]
        return secondCharacter.isNumber && lower.contains(".")
    }

    private static func matchedProtectedBranchName(for rawReference: String) -> String? {
        let trimmed = rawReference.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let strippedPrefix: String
        if trimmed.hasPrefix("refs/heads/") {
            strippedPrefix = String(trimmed.dropFirst("refs/heads/".count))
        } else {
            strippedPrefix = trimmed
        }
        let normalized = strippedPrefix.lowercased()
        return protectedBranchNames.contains(normalized) ? strippedPrefix : nil
    }

    private static func extractGitSubcommandAndArgs(
        from tokens: [String]
    ) -> (subcommand: String, arguments: [String])? {
        guard let firstToken = tokens.first else { return nil }
        let executableName = URL(fileURLWithPath: firstToken).lastPathComponent
        guard executableName == "git" else { return nil }

        var index = 1
        while index < tokens.count {
            let token = tokens[index]
            if globalGitOptionsWithArgument.contains(token) {
                index += 2
                continue
            }
            if token.hasPrefix("--git-dir=") || token.hasPrefix("--work-tree=") || token.hasPrefix("-c") {
                index += 1
                continue
            }
            if token.hasPrefix("-") {
                index += 1
                continue
            }
            let remainingArguments = Array(tokens[(index + 1)...])
            return (token.lowercased(), remainingArguments)
        }
        return nil
    }

    private static func tokenizeShellArguments(_ commandSummary: String) -> [String] {
        commandSummary
            .split(whereSeparator: \.isWhitespace)
            .map { token in
                String(token).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            }
            .filter { !$0.isEmpty }
    }
}
