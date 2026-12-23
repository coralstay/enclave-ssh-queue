// ---
// title: SplitFeedbackFormatter
// description: 분할 권장 요청 거절 시 호출 세션으로 반환할 구조화 피드백(ENCLAVE_ACTION=SPLIT_AND_REPUSH) 포매터
// authors: [coralstay, ai-antigravity]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 승인 카드에서 분할 권장 요청을 되돌려 보낼 때 일반 거절(중단)과 분할 재푸시 요청을 기계적으로 구분하고,
//   ApprovalSlicePolicy가 계산한 3~5파일 분할 버킷·전략·안전 가드를 호출 세션의 표준 오류 출력으로 정확히 전달해야 한다.
// [동작] WorkSliceSummary와 BlastRadiusReport에서 전략(단일 푸시 태그 분할·업무별 분리·순차 푸시/PR 분리)과
//   제어 문자 제거·바이트 상한(12 KiB)이 적용된 ENCLAVE_ACTION=SPLIT_AND_REPUSH 텍스트 블록을 생성한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 단위·컴파일 바이너리 ssh-gate 종단간 테스트로 검증한다.
// [한계] gate.sock 경유 요청(git push 등)의 표준 오류 출력 반환용이며, OpenSSH 1바이트 실패만 허용하는 agent.sock 직접 서명에는 본문을 실을 수 없다.

import Foundation

public enum SplitFeedbackStrategy: String, Codable, Equatable, Sendable {
    case taggedCommitsSinglePush = "TAGGED_COMMITS_SINGLE_PUSH"
    case separateBranchPerWork = "SEPARATE_BRANCH_PER_WORK"
    case sequentialCommitPushOrPullRequestSplit = "SEQUENTIAL_COMMIT_PUSH_OR_PR_SPLIT"
}

public enum SplitFeedbackFormatter {
    public static let actionMarker = "ENCLAVE_ACTION=SPLIT_AND_REPUSH"
    public static let splitExitCode: Int32 = 3
    public static let defaultMaxAutoRetries = 2
    public static let defaultMaxMessageBytes = 12_288

    public static func resolveStrategy(for workSlice: WorkSliceSummary) -> SplitFeedbackStrategy {
        if workSlice.hasMixedWorkNames {
            return .separateBranchPerWork
        }
        let aggregateCap = workSlice.maxModifiedFilesBudget * ApprovalSlicePolicy.maxMultiCommitHumanAggregateMultiplier
        if workSlice.humanModifiedFiles.count > aggregateCap {
            return .sequentialCommitPushOrPullRequestSplit
        }
        return .taggedCommitsSinglePush
    }

    public static func formatGateFeedback(
        request: PendingSignRequest,
        operatorNote: String? = nil,
        maxMessageBytes: Int = defaultMaxMessageBytes
    ) -> String {
        let report = request.blastRadius
        let workSlice = report.workSlice
        let strategy = resolveStrategy(for: workSlice)
        let buckets = resolveSplitBuckets(from: report)
        let sanitizedNote = sanitizeSingleLine(operatorNote ?? "")

        let repositoryPath = sanitizeSingleLine(
            report.repoRoot.isEmpty ? request.workingDirectory : report.repoRoot
        )
        let reasonText = sanitizeSingleLine(resolveReasonText(from: report))
        let nextStepText = sanitizeSingleLine(
            resolveNextStepText(workSlice: workSlice, strategy: strategy, bucketCount: buckets.count)
        )

        var headerLines: [String] = [
            actionMarker,
            "ENCLAVE_REQUEST_ID=\(request.id.uuidString)",
            "ENCLAVE_KEY=\(sanitizeSingleLine(request.keyName))",
        ]
        if !repositoryPath.isEmpty {
            headerLines.append("ENCLAVE_REPO=\(repositoryPath)")
        }
        headerLines.append("ENCLAVE_REASON=\(reasonText)")
        headerLines.append("ENCLAVE_SPLIT_STRATEGY=\(strategy.rawValue)")
        headerLines.append("ENCLAVE_MAX_AUTO_RETRIES=\(defaultMaxAutoRetries)")
        if !sanitizedNote.isEmpty {
            headerLines.append("ENCLAVE_OPERATOR_NOTE=\(sanitizedNote)")
        }

        let footerLine = "ENCLAVE_NEXT_STEP=\(nextStepText)"
        let planLines = buildBoundedPlanLines(
            buckets: buckets,
            headerLines: headerLines,
            footerLine: footerLine,
            maxMessageBytes: max(1024, maxMessageBytes)
        )

        var outputLines = headerLines
        outputLines.append(contentsOf: planLines)
        outputLines.append(footerLine)
        return outputLines.joined(separator: "\n")
    }

    public static func auditReasonSummary(
        report: BlastRadiusReport,
        operatorNote: String? = nil
    ) -> String {
        let baseReason = sanitizeSingleLine(resolveReasonText(from: report))
        let sanitizedNote = sanitizeSingleLine(operatorNote ?? "")
        if sanitizedNote.isEmpty {
            return "분할 요청: \(baseReason)"
        }
        return "분할 요청: \(baseReason) | 메모: \(sanitizedNote)"
    }

    internal static func sanitizeSingleLine(_ rawText: String) -> String {
        var cleanedScalars: [UnicodeScalar] = []
        cleanedScalars.reserveCapacity(rawText.unicodeScalars.count)
        var previousWasSpace = false
        for scalar in rawText.unicodeScalars {
            if scalar == "\n" || scalar == "\r" || scalar == "\t" {
                if !previousWasSpace {
                    cleanedScalars.append(" ")
                    previousWasSpace = true
                }
                continue
            }
            if scalar.value < 0x20 || scalar.value == 0x7F {
                continue
            }
            cleanedScalars.append(scalar)
            previousWasSpace = (scalar == " ")
        }
        return String(String.UnicodeScalarView(cleanedScalars)).trimmingCharacters(in: .whitespaces)
    }

    private static func resolveSplitBuckets(from report: BlastRadiusReport) -> [SplitSliceBucket] {
        if !report.workSlice.suggestedSplits.isEmpty {
            return report.workSlice.suggestedSplits
        }
        guard !report.modifiedFiles.isEmpty else { return [] }
        let workLabel = report.workSlice.primaryWorkTag?.workName ?? ApprovalSlicePolicy.defaultWorkName
        return ApprovalSlicePolicy.suggestSplitPlan(
            modifiedFiles: report.modifiedFiles,
            impacts: report.impacts,
            workName: workLabel,
            maxFilesPerSlice: report.workSlice.maxModifiedFilesBudget
        )
    }

    private static func resolveReasonText(from report: BlastRadiusReport) -> String {
        if let guidance = report.workSlice.budgetGuidance, !guidance.isEmpty {
            return guidance
        }
        if !report.summaryLine.isEmpty {
            return "분할 권장 요청: \(report.summaryLine)"
        }
        return "변경 규모가 커서 3~5파일 단위 커밋 분할이 필요합니다."
    }

    private static func resolveNextStepText(
        workSlice: WorkSliceSummary,
        strategy: SplitFeedbackStrategy,
        bucketCount: Int
    ) -> String {
        let workName = sanitizeSingleLine(workSlice.primaryWorkTag?.workName ?? ApprovalSlicePolicy.defaultWorkName)
        let sliceCount = max(2, bucketCount)
        let aggregateCap = workSlice.maxModifiedFilesBudget * ApprovalSlicePolicy.maxMultiCommitHumanAggregateMultiplier

        switch strategy {
        case .separateBranchPerWork:
            let names = workSlice.distinctWorkNames.map(sanitizeSingleLine).joined(separator: ", ")
            return "혼재된 업무 태그(\(names))를 업무별 브랜치·푸시로 분리한 뒤 git push를 다시 요청하세요. 원격 공유 커밋 강제 덮어쓰기(--force) 금지, 자동 재시도 최대 \(defaultMaxAutoRetries)회."
        case .sequentialCommitPushOrPullRequestSplit:
            return "사람 수정 파일(\(workSlice.humanModifiedFiles.count)개)이 단일 푸시 합산 상한(\(aggregateCap)개)을 초과했습니다. 미푸시 로컬 커밋을 위 \(sliceCount)개 버킷 단위로 분할한 뒤 단계별 순차 푸시(git push origin <커밋SHA>:refs/heads/<브랜치>) 또는 별도 브랜치·Pull Request로 나누어 다시 요청하세요. 강제 푸시(--force) 금지."
        case .taggedCommitsSinglePush:
            return "아직 원격에 푸시되지 않은 로컬 커밋만 위 3~5파일 단위([\(workName)] (1/\(sliceCount))~(\(sliceCount)/\(sliceCount)))로 재구성한 뒤 git push를 다시 요청하세요. 원격 공유 커밋 강제 덮어쓰기(--force) 금지, 자동 재시도 최대 \(defaultMaxAutoRetries)회."
        }
    }

    private static func buildBoundedPlanLines(
        buckets: [SplitSliceBucket],
        headerLines: [String],
        footerLine: String,
        maxMessageBytes: Int
    ) -> [String] {
        guard !buckets.isEmpty else { return [] }
        let fixedOverheadBytes = (headerLines + ["ENCLAVE_SPLIT_PLAN:", footerLine])
            .joined(separator: "\n")
            .utf8
            .count + 64
        let remainingBudget = max(256, maxMessageBytes - fixedOverheadBytes)

        var lines: [String] = ["ENCLAVE_SPLIT_PLAN:"]
        var consumedBytes = 0

        for (index, bucket) in buckets.enumerated() {
            let safeSubject = sanitizeSingleLine(bucket.suggestedCommitSubject)
            let safeFiles = bucket.files.map(sanitizeSingleLine).joined(separator: ", ")
            let candidateLine = "  [\(bucket.stepIndex)/\(bucket.stepTotal)] \(safeSubject): \(safeFiles)"
            let candidateBytes = candidateLine.utf8.count + 1

            if consumedBytes + candidateBytes <= remainingBudget {
                lines.append(candidateLine)
                consumedBytes += candidateBytes
            } else {
                let omittedBuckets = buckets.count - index
                let summaryLine = "  ... 외 \(omittedBuckets)개 버킷 생략 (상세: enclave-ssh-queue blast --plan-split)"
                if consumedBytes + summaryLine.utf8.count + 1 <= remainingBudget + 64 {
                    lines.append(summaryLine)
                }
                break
            }
        }
        return lines
    }
}
