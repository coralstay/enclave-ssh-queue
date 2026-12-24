// ---
// title: QueuePopoverKeysAndHistoryTabs
// description: 메뉴바 팝오버 키 관리 탭·감사 기록 탭·독립 1Hz 경과 시간 레이블 컴포넌트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] 키 생성/목록 UI, 영속 감사 이력 탭, 1Hz 경과 시간 리프 뷰를 QueuePopoverView에서 분리해
//   파일 크기와 중첩 깊이를 줄이고 불필요한 상위 뷰 재그리기를 차단한다.
// [동작] Secure Enclave 키 생성·공개키 복사, 최근 감사 이력 카드·링크 열기, 1초 주기 경과 시간 표시를 렌더링한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 팝오버 탭 전환으로 검증한다.
// [한계] macOS 14 이상 SwiftUI 데스크톱 레이아웃 전용이다.

import AppKit
import EnclaveSSHQueueCore
import SwiftUI

struct QueueKeysTabView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        VStack(spacing: 0) {
            KeyCreationHeaderView(viewModel: viewModel)
                .padding(12)
            Divider()
            if viewModel.keys.isEmpty {
                EmptyKeysListView()
            } else {
                keysScrollList
            }
        }
    }

    private var keysScrollList: some View {
        let humanKeys = viewModel.keys.filter { $0.approvalPolicy.isHumanPolicy }.sorted { $0.name < $1.name }
        let agentKeys = viewModel.keys.filter { !$0.approvalPolicy.isHumanPolicy }.sorted { $0.name < $1.name }
        return ScrollView {
            LazyVStack(alignment: .leading, spacing: 10) {
                KeyCategorySectionView(
                    viewModel: viewModel,
                    title: "사람 키 · Touch ID 승인 필요 (\(humanKeys.count))",
                    systemImage: "person.badge.shield.checkmark.fill",
                    accentColor: .green,
                    emptyText: "등록된 사람 키가 없습니다.",
                    keys: humanKeys
                )
                KeyCategorySectionView(
                    viewModel: viewModel,
                    title: "AI 에이전트 키 · 자동 서명 (\(agentKeys.count))",
                    systemImage: "cpu",
                    accentColor: .blue,
                    emptyText: "등록된 AI 에이전트 키가 없습니다.",
                    keys: agentKeys
                )
            }
            .padding(12)
        }
    }
}

private struct KeyCategorySectionView: View {
    @ObservedObject var viewModel: QueueViewModel
    let title: String
    let systemImage: String
    let accentColor: Color
    let emptyText: String
    let keys: [ManagedKeyMetadata]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accentColor)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            if keys.isEmpty {
                Text(emptyText)
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .padding(.leading, 4)
            } else {
                ForEach(keys) { key in
                    ManagedKeyCardView(viewModel: viewModel, key: key)
                }
            }
        }
    }
}

private struct KeyCreationHeaderView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            inputActionRow
            policyPicker
        }
    }

    private var inputActionRow: some View {
        HStack(spacing: 6) {
            TextField("새 키 이름 (예: human-sign-git, ai-sign-antigravity)", text: $viewModel.newKeyName)
                .textFieldStyle(.roundedBorder)
            Button("생성") {
                let trimmed = viewModel.newKeyName.trimmingCharacters(in: .whitespacesAndNewlines)
                viewModel.createKey(name: trimmed, policy: viewModel.newKeyPolicy)
                viewModel.newKeyName = ""
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.newKeyName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button {
                viewModel.reloadKeys()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .help("디스크 키 목록 새로고침")
        }
    }

    private var policyPicker: some View {
        Picker("승인 정책", selection: $viewModel.newKeyPolicy) {
            Text("사람 (Touch ID 토글+클릭)").tag(KeyApprovalPolicy.toggleClick)
            Text("AI 에이전트 (자동 서명+감사)").tag(KeyApprovalPolicy.autoSign)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }
}

private struct EmptyKeysListView: View {
    var body: some View {
        VStack(spacing: 6) {
            Spacer()
            Text("등록된 Secure Enclave 키가 없습니다.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct ManagedKeyCardView: View {
    @ObservedObject var viewModel: QueueViewModel
    let key: ManagedKeyMetadata

    private var isEditingName: Bool {
        viewModel.renamingKeyID == key.id
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                keyMetadataColumn
                Spacer()
                if !isEditingName {
                    Button("이름 변경") {
                        viewModel.beginRenamingKey(key)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Button("공개키 복사") {
                    viewModel.copyToClipboard(
                        key.publicKeyOpenSSH,
                        toast: "'\(key.name)' OpenSSH 공개키를 복사했습니다."
                    )
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            if isEditingName {
                renameEditorRow
            }
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(
                    key.approvalPolicy.isHumanPolicy ? Color.green.opacity(0.32) : Color.blue.opacity(0.28),
                    lineWidth: 1
                )
        )
    }

    private var keyMetadataColumn: some View {
        let isHuman = key.approvalPolicy.isHumanPolicy
        let purposeLabel = inferKeyPurposeLabel(keyName: key.name)
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 5) {
                Text(isHuman ? "사람" : "AI")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(isHuman ? .green : .blue)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(Capsule().fill((isHuman ? Color.green : Color.blue).opacity(0.16)))
                Text(key.name)
                    .font(.subheadline.monospaced().weight(.semibold))
                    .lineLimit(1)
                if let purposeLabel {
                    Text(purposeLabel)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(Color.secondary.opacity(0.12)))
                }
            }
            HStack(spacing: 6) {
                Text(key.approvalPolicy.displayBadge)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(isHuman ? .green : .blue)
                Text("·")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                Text(key.fingerprint)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
    }

    private var renameEditorRow: some View {
        HStack(spacing: 6) {
            TextField("새 키 이름 (예: human-auth-github)", text: $viewModel.renameKeyDraft)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
            Button("저장") {
                viewModel.commitRenamingKey(keyID: key.id)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(viewModel.renameKeyDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("취소") {
                viewModel.cancelRenamingKey()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }

    private func inferKeyPurposeLabel(keyName: String) -> String? {
        let lower = keyName.lowercased()
        if lower.contains("-auth") || lower.hasSuffix("auth") {
            return "원격 인증"
        }
        if lower.contains("-sign") || lower.contains("signing") || lower.hasPrefix("ai-") {
            return "커밋 서명"
        }
        return nil
    }
}

struct QueueHistoryTabView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        VStack(spacing: 0) {
            HistoryDayNavigationBar(viewModel: viewModel)
            Divider()
            HistoryActionButtonBar(viewModel: viewModel)
            if viewModel.pendingHistoryDeleteAction != nil {
                Divider()
                HistoryDeleteConfirmationBar(viewModel: viewModel)
            }
            Divider()
            if viewModel.displayedDayHistory.isEmpty {
                EmptyHistoryListView(
                    selectedDayLabel: viewModel.selectedHistoryDayLabel,
                    totalHistoryCount: viewModel.totalHistoryCount
                )
            } else {
                historyScrollList
            }
        }
    }

    private var historyScrollList: some View {
        ScrollView {
            LazyVStack(spacing: 6) {
                ForEach(viewModel.displayedDayHistory) { entry in
                    HistoryEntryCardView(entry: entry, showDateInTimestamp: false)
                }
            }
            .padding(12)
        }
    }
}

private struct HistoryDayNavigationBar: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        HStack(spacing: 6) {
            Button {
                viewModel.stepHistoryDay(by: -1)
            } label: {
                Image(systemName: "chevron.left")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("이전 날짜 감사 기록 보기")

            Text("\(viewModel.selectedHistoryDayLabel) · \(viewModel.displayedDayHistory.count)건")
                .font(.caption.weight(.semibold))
                .monospacedDigit()

            Button {
                viewModel.stepHistoryDay(by: 1)
            } label: {
                Image(systemName: "chevron.right")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(viewModel.isSelectedHistoryDateToday)
            .help("다음 날짜 감사 기록 보기")

            if !viewModel.isSelectedHistoryDateToday {
                Button("오늘") {
                    viewModel.jumpHistoryToToday()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Spacer()

            Text("누적 \(viewModel.totalHistoryCount)건")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
    }
}

private struct HistoryActionButtonBar: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        HStack(spacing: 6) {
            Button {
                viewModel.openAllHistoryWindow()
            } label: {
                Label("모든 기록 보기", systemImage: "list.bullet.rectangle")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("누적된 전체 감사 기록을 검색·필터 가능한 창에서 확인합니다.")

            Spacer()

            HistoryCleanupButtonStrip(viewModel: viewModel)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
    }
}

struct HistoryCleanupButtonStrip: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        let isEnabled = viewModel.isHistoryDeleteEnabled && viewModel.totalHistoryCount > 0
        HStack(spacing: 6) {
            Button("30일 이전 삭제") {
                viewModel.requestHistoryDeleteConfirmation(.pruneOlderThan30Days)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!isEnabled)
            .help(
                viewModel.isHistoryDeleteEnabled
                    ? "30일보다 오래된 완료 감사 기록을 삭제합니다."
                    : "Touch ID 승인 토글이 OFF 상태입니다. 삭제하려면 먼저 토글을 켜 주세요."
            )

            Button("모든 기록 삭제") {
                viewModel.requestHistoryDeleteConfirmation(.deleteAllCompleted)
            }
            .buttonStyle(.bordered)
            .tint(.red)
            .controlSize(.small)
            .disabled(!isEnabled)
            .help(
                viewModel.isHistoryDeleteEnabled
                    ? "누적된 모든 완료 감사 기록을 삭제합니다 (진행 중인 대기 요청은 보호됨)."
                    : "Touch ID 승인 토글이 OFF 상태입니다. 삭제하려면 먼저 토글을 켜 주세요."
            )
        }
    }
}

struct HistoryDeleteConfirmationBar: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        if let action = viewModel.pendingHistoryDeleteAction {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Text(action.promptText)
                    .font(.caption2)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("취소") {
                    viewModel.cancelHistoryDeleteConfirmation()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Button(action.confirmButtonTitle) {
                    viewModel.confirmPendingHistoryDelete()
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(Color.orange.opacity(0.14))
        }
    }
}

private struct EmptyHistoryListView: View {
    let selectedDayLabel: String
    let totalHistoryCount: Int

    var body: some View {
        VStack(spacing: 6) {
            Spacer()
            Text("\(selectedDayLabel) 감사 기록이 없습니다.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if totalHistoryCount > 0 {
                Text("누적 기록 \(totalHistoryCount)건이 있습니다. '모든 기록 보기' 또는 ◀ 버튼으로 이전 날짜를 확인하세요.")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct HistoryEntryCardView: View {
    let entry: AuditLogEntry
    var showDateInTimestamp: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            headerRow
            summaryText
            if !entry.blastRadiusSummary.isEmpty {
                Text("영향 범위: \(entry.blastRadiusSummary)")
                    .font(.caption2)
                    .foregroundStyle(.orange)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            footerMetadataRow
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(Color.secondary.opacity(0.06))
        )
    }

    private var headerRow: some View {
        HStack(spacing: 6) {
            Text(entry.outcome.label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(outcomeColor(for: entry.outcome))
            Text(entry.keyName)
                .font(.caption.monospaced())
            Text(entry.payloadBadge)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            Text(formattedTimestamp)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)
        }
    }

    private var formattedTimestamp: String {
        if showDateInTimestamp {
            return Self.dateTimeFormatter.string(from: entry.timestamp)
        }
        return Self.timeFormatter.string(from: entry.timestamp)
    }

    @ViewBuilder
    private var summaryText: some View {
        if !entry.reasonSummary.isEmpty {
            Text(entry.reasonSummary)
                .font(.caption2)
                .lineLimit(2)
                .truncationMode(.tail)
        } else if !entry.overviewText.isEmpty {
            Text(entry.overviewText)
                .font(.caption2)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private var footerMetadataRow: some View {
        HStack(spacing: 8) {
            if !entry.sessionID.isEmpty {
                Text("세션: \(entry.sessionID)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
            }
            if !entry.terminalWindow.isEmpty {
                Text("창: \(entry.terminalWindow)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer()
            if let url = validExternalURL(entry.contextLinkURL) {
                Button {
                    NSWorkspace.shared.open(url)
                } label: {
                    Label(linkButtonTitle(for: url), systemImage: "link")
                        .font(.caption2)
                }
                .buttonStyle(.link)
                .help(entry.contextLinkURL)
            }
        }
    }

    private func outcomeColor(for outcome: DecisionOutcome) -> Color {
        switch outcome {
        case .approved: return .green
        case .autoApproved: return .blue
        case .rejected: return .orange
        case .splitRequested: return .indigo
        case .clientDisconnected, .abortedOnRestart: return .secondary
        case .signingFailed: return .red
        }
    }

    private static let timeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    private static let dateTimeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }()
}

/// Isolated 1 Hz leaf view so elapsed-time updates NEVER redraw the parent popover or blast-radius rows.
struct UnlockedElapsedLabel: View {
    let unlockedAt: Date?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { context in
            Text("\(elapsedText(at: context.date)) · 직접 끌 때까지 유지되며, 아래 마우스 클릭으로만 서명됩니다.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func elapsedText(at now: Date) -> String {
        guard let unlockedAt else { return "켜짐" }
        let seconds = max(0, Int(now.timeIntervalSince(unlockedAt)))
        if seconds < 60 { return "\(seconds)초 전 켜짐" }
        let minutes = seconds / 60
        if minutes < 60 { return "\(minutes)분 전 켜짐" }
        return "\(minutes / 60)시간 \(minutes % 60)분 전 켜짐"
    }
}

/// Isolated 1 Hz leaf view for per-card elapsed seconds.
struct RequestElapsedLabel: View {
    let createdAt: Date
    let highlightAfter30s: Bool

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { context in
            let elapsed = max(0, Int(context.date.timeIntervalSince(createdAt)))
            Text("\(elapsed)초 경과")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(highlightAfter30s && elapsed >= 30 ? Color.orange : Color.secondary)
        }
    }
}
