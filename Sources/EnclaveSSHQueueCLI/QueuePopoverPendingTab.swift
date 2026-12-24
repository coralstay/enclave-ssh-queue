// ---
// title: QueuePopoverPendingTab
// description: 메뉴바 팝오버 승인 대기 아웃박스 탭 및 개별 요청 카드 컴포넌트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] 승인 대기열 툴바, 잠금 안내 배너, 개별 요청 카드의 SwiftUI 중첩 깊이를 5 이하로 평탄화하고
//   대기열 UI를 키 관리·감사 기록 탭과 독립적으로 관리한다.
// [동작] 대기 요청 목록, 리프레시·일괄 승인·거절 버튼, 요청 메타데이터(사유·개요·세션·창·프로세스)와 링크를 렌더링한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 실행 시 대기 요청 카드 표시·승인/거절로 검증한다.
// [한계] macOS 14 이상 SwiftUI 데스크톱 레이아웃 전용이다.

import AppKit
import EnclaveSSHQueueCore
import SwiftUI

internal func validExternalURL(_ raw: String) -> URL? {
    let safeURL = PeerProcessInspector.sanitizeLinkURL(raw)
    guard !safeURL.isEmpty else { return nil }
    return URL(string: safeURL)
}

internal func linkButtonTitle(for url: URL) -> String {
    if url.scheme?.lowercased() == "file" {
        return "세션 로그"
    }
    if url.host?.lowercased().contains("github.com") == true {
        return "저장소 열기"
    }
    return "링크 열기"
}

struct QueuePendingTabView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        VStack(spacing: 0) {
            if !viewModel.pending.isEmpty {
                PendingQueueToolbarView(viewModel: viewModel)
                Divider()
                if !viewModel.unlockState.isUnlocked {
                    LockedReadOnlyNoticeView()
                    Divider()
                }
            }
            if viewModel.pending.isEmpty {
                EmptyPendingQueueView()
            } else {
                pendingScrollList
            }
        }
    }

    private var pendingScrollList: some View {
        ScrollView {
            LazyVStack(spacing: 8) {
                ForEach(viewModel.pending) { item in
                    PendingRequestCardView(viewModel: viewModel, item: item)
                }
            }
            .padding(12)
        }
    }
}

private struct PendingQueueToolbarView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        HStack(spacing: 6) {
            Text("승인 대기 아웃박스 \(viewModel.pending.count)건")
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
            Spacer()
            refreshAllButton
            rejectAllButton
            approveAllButton
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var refreshAllButton: some View {
        Button {
            viewModel.refreshAll()
        } label: {
            refreshButtonLabel
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(viewModel.isRefreshing)
        .help("대기 중인 요청의 최신 수정 파일·영향 범위·요청 사유·연결 생존 여부를 새로고침합니다.")
    }

    @ViewBuilder
    private var refreshButtonLabel: some View {
        if viewModel.isRefreshing {
            ProgressView()
                .controlSize(.mini)
        } else {
            Label("리프레시", systemImage: "arrow.clockwise")
        }
    }

    private var rejectAllButton: some View {
        Button("모두 거절") {
            viewModel.rejectAll()
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(!viewModel.isActionEnabled)
        .help(
            viewModel.isActionEnabled
                ? "대기 중인 모든 요청을 거절합니다."
                : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요."
        )
    }

    private var approveAllButton: some View {
        Button("모두 승인") {
            viewModel.approveAll()
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.small)
        .disabled(!viewModel.isActionEnabled)
        .help(
            viewModel.isActionEnabled
                ? "대기 중인 모든 요청을 승인합니다."
                : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요."
        )
    }
}

private struct LockedReadOnlyNoticeView: View {
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.fill")
                .foregroundStyle(.orange)
            Text("Touch ID 승인 토글 OFF — 승인·거절은 잠겨 있으며, 파일 클릭 Diff 확인과 리프레시는 읽기 전용으로 가능합니다.")
                .font(.caption.weight(.medium))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.14))
    }
}

private struct EmptyPendingQueueView: View {
    var body: some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "tray")
                .font(.system(size: 28))
                .foregroundStyle(.secondary)
            Text("대기 중인 서명 요청이 없습니다.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Text("사람 키(git push · git commit -S) 요청이 여기에 쌓이며, AI 자동 서명 키는 감사 기록 탭에 남습니다.")
                .font(.caption)
                .foregroundStyle(.tertiary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct PendingRequestCardView: View {
    @ObservedObject var viewModel: QueueViewModel
    let item: PendingSignRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            PendingCardHeaderRow(item: item)
            if let highRiskWarning = item.remoteOperationAssessment.warningSummary {
                HighRiskPushWarningBanner(message: highRiskWarning)
            }
            metadataLines
            if !item.blastRadius.isEmpty {
                BlastRadiusDisclosureView(viewModel: viewModel, requestID: item.id, report: item.blastRadius)
            }
            PendingCardActionRow(viewModel: viewModel, item: item)
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(
                    item.remoteOperationAssessment.isHighRisk
                        ? Color.red.opacity(0.55)
                        : Color.secondary.opacity(0.28),
                    lineWidth: item.remoteOperationAssessment.isHighRisk ? 1.5 : 1
                )
        )
    }

    @ViewBuilder
    private var metadataLines: some View {
        if !item.reasonSummary.isEmpty {
            MetadataLineView(icon: "text.bubble", label: "사유", value: item.reasonSummary)
        }
        MetadataLineView(icon: "doc.text", label: "개요", value: item.overviewLine)
        MetadataLineView(
            icon: "person.badge.key",
            label: "세션",
            value: item.sessionID.isEmpty ? "미확인" : item.sessionID,
            monospaced: true
        )
        MetadataLineView(
            icon: "macwindow",
            label: "창",
            value: item.terminalWindow.isEmpty ? "미확인" : item.terminalWindow
        )
        MetadataLineView(icon: "terminal", label: "프로세스", value: item.peer.displayLabel, muted: true)
    }
}

private struct PendingCardHeaderRow: View {
    let item: PendingSignRequest

    var body: some View {
        HStack(spacing: 6) {
            Text(item.payloadSummary.badgeTitle)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Capsule().fill(Color.accentColor.opacity(0.15)))
            Text(item.keyName)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
            Text(item.callerKind)
                .font(.caption2.weight(.medium))
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Capsule().fill(Color.purple.opacity(0.14)))
            optionalBadges
            Spacer()
            RequestElapsedLabel(
                createdAt: item.createdAt,
                highlightAfter30s: item.requestKind != .preConnectGate
            )
        }
    }

    @ViewBuilder
    private var optionalBadges: some View {
        let assessment = item.remoteOperationAssessment
        if let directionTitle = assessment.directionBadgeTitle {
            Text(directionTitle)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(directionBadgeColor(for: assessment))
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Capsule().fill(directionBadgeColor(for: assessment).opacity(0.16)))
        }
        if let workTag = item.blastRadius.workTagBadge {
            Text(workTag)
                .font(.caption2.monospaced().weight(.semibold))
                .foregroundStyle(.indigo)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Capsule().fill(Color.indigo.opacity(0.14)))
        }
        if item.requestKind == .preConnectGate {
            Text("유휴 만료 없음")
                .font(.caption2.weight(.medium))
                .foregroundStyle(.teal)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Capsule().fill(Color.teal.opacity(0.14)))
        }
    }

    private func directionBadgeColor(for assessment: RemoteGitOperationAssessment) -> Color {
        switch assessment.kind {
        case .highRiskPush:
            return .red
        case .writePush:
            return .orange
        case .readOnlySync:
            return .blue
        case .other:
            return .secondary
        }
    }
}

private struct HighRiskPushWarningBanner: View {
    let message: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "exclamationmark.shield.fill")
                .font(.caption)
                .foregroundStyle(.red)
            Text(message)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(Color.red.opacity(0.12))
        )
    }
}

private struct PendingCardActionRow: View {
    @ObservedObject var viewModel: QueueViewModel
    let item: PendingSignRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            if hasExternalLinks {
                HStack(spacing: 10) {
                    contextLinks
                    Spacer()
                }
            }
            HStack(spacing: 6) {
                if !item.blastRadius.impacts.isEmpty {
                    OpenP4MergeDetailControl(viewModel: viewModel, report: item.blastRadius)
                }
                Spacer()
                refreshItemButton
                if shouldShowSplitRequestButton {
                    requestSplitItemButton
                }
                rejectItemButton
                approveItemButton
            }
        }
    }

    private var hasExternalLinks: Bool {
        validExternalURL(item.contextLinkURL) != nil || validExternalURL(item.sessionLinkURL) != nil
    }

    @ViewBuilder
    private var contextLinks: some View {
        if let primaryURL = validExternalURL(item.contextLinkURL) {
            Button {
                NSWorkspace.shared.open(primaryURL)
            } label: {
                Label(linkButtonTitle(for: primaryURL), systemImage: "link")
                    .font(.caption2)
            }
            .buttonStyle(.link)
            .help(item.contextLinkURL)
        }
        if let sessionURL = validExternalURL(item.sessionLinkURL), item.sessionLinkURL != item.contextLinkURL {
            Button {
                NSWorkspace.shared.open(sessionURL)
            } label: {
                Label("세션 로그", systemImage: "doc.text.magnifyingglass")
                    .font(.caption2)
            }
            .buttonStyle(.link)
            .help(item.sessionLinkURL)
        }
    }

    private var refreshItemButton: some View {
        Button {
            viewModel.refresh(requestID: item.id)
        } label: {
            Image(systemName: "arrow.clockwise")
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(viewModel.isRefreshing)
        .help("이 요청의 최신 수정 파일·영향 범위·요청 사유를 즉시 새로고침합니다.")
    }

    private var shouldShowSplitRequestButton: Bool {
        item.requestKind == .preConnectGate && item.blastRadius.isLargeChange()
    }

    private var requestSplitItemButton: some View {
        let isEnabled = viewModel.isActionEnabled
        return Button("분할 요청") {
            viewModel.requestSplit(requestID: item.id)
        }
        .buttonStyle(.bordered)
        .tint(.orange)
        .controlSize(.small)
        .disabled(!isEnabled)
        .help(
            isEnabled
                ? "3~5파일 분할 계획(ENCLAVE_ACTION=SPLIT_AND_REPUSH)을 호출 세션으로 반환해 커밋 분할 후 재푸시를 요청합니다."
                : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요."
        )
    }

    private var rejectItemButton: some View {
        let isEnabled = viewModel.isActionEnabled
        return Button("거절") {
            viewModel.reject(requestID: item.id)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(!isEnabled)
        .help(
            isEnabled
                ? "이 서명 요청을 거절합니다."
                : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요."
        )
    }

    private var approveItemButton: some View {
        let isEnabled = viewModel.isActionEnabled
        let badge = item.blastRadius.buttonBadge
        let tooltip = blastRadiusTooltip(item.blastRadius)
        return Button {
            viewModel.approve(requestID: item.id)
        } label: {
            Text(badge.isEmpty ? "승인" : "승인 (\(badge))")
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.small)
        .disabled(!isEnabled)
        .help(
            isEnabled
                ? tooltip
                : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요.\n\n" + tooltip
        )
    }
}

private struct MetadataLineView: View {
    let icon: String
    let label: String
    let value: String
    var monospaced: Bool = false
    var muted: Bool = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Image(systemName: icon)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 13)
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 44, alignment: .leading)
            Text(value)
                .font(monospaced ? .caption2.monospaced() : .caption)
                .foregroundStyle(muted ? .secondary : .primary)
                .lineLimit(2)
                .truncationMode(.middle)
        }
    }
}
