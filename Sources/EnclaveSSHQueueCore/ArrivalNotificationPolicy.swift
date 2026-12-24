// ---
// title: ArrivalNotificationPolicy
// description: 승인 대기 요청 도착 시 macOS 배너 알림 발송·중복 차단·스로틀링 및 문구 포맷을 결정하는 순수 정책 모듈
// authors: [coralstay, ai-antigravity]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-24'
// updated_date: '2026-12-24'
// ---
// [왜] 대기 요청이 gate.sock이나 agent.sock에 들어왔을 때 메뉴바 숫자만 바뀌면 수 시간 놓치는 문제가 생긴다.
//   팝오버가 닫혀 있을 때만 새 요청을 macOS 배너 알림으로 알리고, 이미 팝오버를 보고 있거나 연속 요청 폭주 시에는
//   중복 알림을 차단하는 규칙을 UserNotifications 없이 단위 테스트 가능하도록 순수 정책으로 분리한다.
// [동작] 직전 대기 집합과 현재 대기 목록, 팝오버 열림 여부, 마지막 알림 시각을 비교해 PendingArrivalAlert 생성 여부를 반환한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/QueuePolicyBlastAndStressTests.swift의 상태 전이·스로틀링 테스트로 검증한다.
// [한계] 실제 macOS 시스템 알림 권한 승인 여부와 배너 표시 구현은 EnclaveSSHQueueCLI의 ArrivalNotificationCenter가 담당한다.

import Foundation

public struct PendingArrivalAlert: Equatable, Sendable {
    public let identifier: String
    public let title: String
    public let subtitle: String
    public let body: String
    public let isHighRisk: Bool

    public init(
        identifier: String,
        title: String,
        subtitle: String,
        body: String,
        isHighRisk: Bool
    ) {
        self.identifier = identifier
        self.title = title
        self.subtitle = subtitle
        self.body = body
        self.isHighRisk = isHighRisk
    }
}

public struct ArrivalNotificationState: Equatable, Sendable {
    public var notifiedRequestIDs: Set<UUID>
    public var lastNotificationAt: Date?
    public let minimumIntervalSeconds: TimeInterval

    public init(
        notifiedRequestIDs: Set<UUID> = [],
        lastNotificationAt: Date? = nil,
        minimumIntervalSeconds: TimeInterval = 5.0
    ) {
        self.notifiedRequestIDs = notifiedRequestIDs
        self.lastNotificationAt = lastNotificationAt
        self.minimumIntervalSeconds = max(0, minimumIntervalSeconds)
    }
}

public enum ArrivalNotificationPolicy {
    private static let maxBodyCharacters = 140

    public static func evaluate(
        previousPendingIDs: Set<UUID>,
        currentPending: [PendingSignRequest],
        isPopoverVisible: Bool,
        state: inout ArrivalNotificationState,
        now: Date
    ) -> PendingArrivalAlert? {
        let activeRequestIDs = Set(currentPending.map(\.id))
        state.notifiedRequestIDs.formIntersection(activeRequestIDs)

        let newlyArrivedRequests = currentPending.filter {
            !previousPendingIDs.contains($0.id) && !state.notifiedRequestIDs.contains($0.id)
        }
        guard !newlyArrivedRequests.isEmpty else {
            return nil
        }

        let newRequestIDs = Set(newlyArrivedRequests.map(\.id))
        if isPopoverVisible {
            state.notifiedRequestIDs.formUnion(newRequestIDs)
            return nil
        }

        let hasHighRiskArrival = newlyArrivedRequests.contains { $0.remoteOperationAssessment.isHighRisk }
        let transitionedFromEmpty = previousPendingIDs.isEmpty
        if !transitionedFromEmpty && !hasHighRiskArrival,
           let lastSentAt = state.lastNotificationAt,
           now.timeIntervalSince(lastSentAt) < state.minimumIntervalSeconds
        {
            state.notifiedRequestIDs.formUnion(newRequestIDs)
            return nil
        }

        let featuredRequest = selectFeaturedRequest(from: newlyArrivedRequests)
        state.notifiedRequestIDs.formUnion(newRequestIDs)
        state.lastNotificationAt = now

        return buildAlert(for: featuredRequest, totalPendingCount: currentPending.count)
    }

    private static func selectFeaturedRequest(from candidates: [PendingSignRequest]) -> PendingSignRequest {
        if let highRiskRequest = candidates.first(where: { $0.remoteOperationAssessment.isHighRisk }) {
            return highRiskRequest
        }
        return candidates.max(by: { $0.createdAt < $1.createdAt }) ?? candidates[0]
    }

    private static func buildAlert(
        for request: PendingSignRequest,
        totalPendingCount: Int
    ) -> PendingArrivalAlert {
        let assessment = request.remoteOperationAssessment
        let titlePrefix: String
        switch assessment.kind {
        case .highRiskPush:
            titlePrefix = "고위험 푸시 승인 대기"
        case .writePush:
            titlePrefix = "Git 푸시 승인 대기"
        case .readOnlySync:
            titlePrefix = "Git 읽기 동기화 승인 대기"
        case .other:
            titlePrefix = "서명 승인 대기"
        }

        let title = "\(titlePrefix) (\(totalPendingCount)건)"
        let subtitleParts = [request.keyName, request.callerKind].filter { !$0.isEmpty }
        let subtitle = subtitleParts.joined(separator: " · ")

        let rawBody: String
        if let warningSummary = assessment.warningSummary {
            let detail = !request.reasonSummary.isEmpty ? request.reasonSummary : request.overviewLine
            rawBody = detail.isEmpty ? warningSummary : "\(warningSummary) — \(detail)"
        } else if !request.reasonSummary.isEmpty {
            rawBody = request.reasonSummary
        } else {
            rawBody = request.overviewLine
        }

        return PendingArrivalAlert(
            identifier: "enclave-pending-\(request.id.uuidString)",
            title: title,
            subtitle: sanitizeSingleLine(subtitle),
            body: sanitizeSingleLine(rawBody),
            isHighRisk: assessment.isHighRisk
        )
    }

    private static func sanitizeSingleLine(_ rawText: String) -> String {
        let filteredScalars = rawText.unicodeScalars.map { scalar -> Character in
            if scalar == "\n" || scalar == "\r" || scalar == "\t" {
                return " "
            }
            if scalar.value < 0x20 || scalar.value == 0x7F {
                return " "
            }
            return Character(scalar)
        }
        let collapsed = String(filteredScalars)
            .split(whereSeparator: \.isWhitespace)
            .joined(separator: " ")
        if collapsed.count <= maxBodyCharacters {
            return collapsed
        }
        return String(collapsed.prefix(maxBodyCharacters - 1)) + "…"
    }
}
