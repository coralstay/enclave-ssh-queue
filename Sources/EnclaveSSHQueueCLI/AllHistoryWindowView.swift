// ---
// title: AllHistoryWindowView
// description: 누적된 전체 감사 기록을 검색·상태 필터·정리 버튼과 함께 조회하는 독립 macOS 창 및 뷰
// authors: [coralstay, ai-antigravity]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-24'
// updated_date: '2026-12-24'
// ---
// [왜] 메뉴바 팝오버(540x640)는 하루 단위 빠른 확인에 맞추고, 수백~수천 건으로 누적된 전체 감사 이력은
//   창을 닫히지 않게 유지한 채 검색·필터링·정리할 수 있는 독립 창으로 분리한다.
// [동작] NSWindow 기반 AllHistoryWindowController가 QueueViewModel의 전체 감사 이력을 LazyVStack으로 렌더링하고
//   검색어·처리 결과 필터와 '30일 이전 삭제'·'모든 기록 삭제' 버튼을 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS에서 팝오버 '모든 기록 보기' 버튼 클릭 시 창 열림·필터·갱신으로 검증한다.
// [한계] macOS 14 이상 AppKit/SwiftUI GUI 로그인 세션 환경 전용이다.

import AppKit
import EnclaveSSHQueueCore
import SwiftUI

enum AllHistoryOutcomeFilter: String, CaseIterable, Identifiable {
    case all = "전체"
    case approved = "승인됨"
    case autoApproved = "AI 자동"
    case rejected = "거절됨"
    case splitRequested = "분할 요청"
    case failedOrAborted = "실패·이탈"

    var id: String { rawValue }

    func matches(_ outcome: DecisionOutcome) -> Bool {
        switch self {
        case .all:
            return true
        case .approved:
            return outcome == .approved
        case .autoApproved:
            return outcome == .autoApproved
        case .rejected:
            return outcome == .rejected
        case .splitRequested:
            return outcome == .splitRequested
        case .failedOrAborted:
            switch outcome {
            case .clientDisconnected, .abortedOnRestart, .signingFailed:
                return true
            case .approved, .autoApproved, .rejected, .splitRequested:
                return false
            }
        }
    }
}

@MainActor
final class AllHistoryWindowController: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private weak var viewModel: QueueViewModel?

    func show(viewModel: QueueViewModel) {
        self.viewModel = viewModel
        if let existingWindow = window {
            NSApplication.shared.activate(ignoringOtherApps: true)
            existingWindow.makeKeyAndOrderFront(nil)
            return
        }

        let createdWindow = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 760, height: 620),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        createdWindow.title = "enclave-ssh-queue — 전체 감사 기록"
        createdWindow.minSize = NSSize(width: 560, height: 420)
        createdWindow.isReleasedWhenClosed = false
        createdWindow.delegate = self
        createdWindow.contentViewController = NSHostingController(
            rootView: AllHistoryWindowView(viewModel: viewModel)
        )
        createdWindow.center()
        self.window = createdWindow

        NSApplication.shared.activate(ignoringOtherApps: true)
        createdWindow.makeKeyAndOrderFront(nil)
    }

    func close() {
        window?.close()
    }

    func windowWillClose(_ notification: Notification) {
        viewModel?.handleAllHistoryWindowClosed()
    }
}

struct AllHistoryWindowView: View {
    @ObservedObject var viewModel: QueueViewModel

    private var filteredEntries: [AuditLogEntry] {
        let trimmedQuery = viewModel.allHistorySearchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return viewModel.allHistoryEntries.filter { entry in
            guard viewModel.allHistoryOutcomeFilter.matches(entry.outcome) else { return false }
            guard !trimmedQuery.isEmpty else { return true }
            return entry.keyName.lowercased().contains(trimmedQuery)
                || entry.reasonSummary.lowercased().contains(trimmedQuery)
                || entry.overviewText.lowercased().contains(trimmedQuery)
                || entry.sessionID.lowercased().contains(trimmedQuery)
                || entry.terminalWindow.lowercased().contains(trimmedQuery)
                || entry.blastRadiusSummary.lowercased().contains(trimmedQuery)
                || entry.outcome.label.lowercased().contains(trimmedQuery)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            windowHeader
            Divider()
            filterBar
            Divider()
            cleanupBar
            if viewModel.pendingHistoryDeleteAction != nil {
                Divider()
                HistoryDeleteConfirmationBar(viewModel: viewModel)
            }
            Divider()
            contentList
        }
        .frame(minWidth: 560, minHeight: 420)
        .onAppear {
            viewModel.reloadAllHistoryEntries()
        }
    }

    private var windowHeader: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text("전체 감사 기록 (\(filteredEntries.count) / 누적 \(viewModel.totalHistoryCount)건)")
                    .font(.headline)
                Text(retentionDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                viewModel.reloadAllHistoryEntries()
                viewModel.reloadSelectedHistoryDay()
            } label: {
                Label("새로고침", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var retentionDescription: String {
        if viewModel.auditRetentionDays > 0 {
            return "보존 정책: \(viewModel.auditRetentionDays)일 초과 완료 기록은 데몬 시작 시 및 24시간마다 자동 정리됩니다."
        }
        return "보존 정책: 자동 삭제 비활성화 (수동 삭제 버튼으로만 정리)"
    }

    private var filterBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            TextField("키 이름 · 사유 · 개요 · 세션 · 창 제목 검색", text: $viewModel.allHistorySearchQuery)
                .textFieldStyle(.roundedBorder)
                .font(.caption)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(AllHistoryOutcomeFilter.allCases) { filterOption in
                        outcomeFilterButton(filterOption)
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    @ViewBuilder
    private func outcomeFilterButton(_ filterOption: AllHistoryOutcomeFilter) -> some View {
        if viewModel.allHistoryOutcomeFilter == filterOption {
            Button(filterOption.rawValue) {
                viewModel.allHistoryOutcomeFilter = filterOption
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        } else {
            Button(filterOption.rawValue) {
                viewModel.allHistoryOutcomeFilter = filterOption
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }

    private var cleanupBar: some View {
        HStack(spacing: 6) {
            Text("정리 작업 (진행 중인 대기 요청은 보호됨)")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            HistoryCleanupButtonStrip(viewModel: viewModel)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    @ViewBuilder
    private var contentList: some View {
        if filteredEntries.isEmpty {
            VStack(spacing: 6) {
                Spacer()
                Text(
                    viewModel.allHistoryEntries.isEmpty
                        ? "누적된 감사 기록이 없습니다."
                        : "검색·필터 조건과 일치하는 감사 기록이 없습니다."
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 6) {
                    ForEach(filteredEntries) { entry in
                        HistoryEntryCardView(entry: entry, showDateInTimestamp: true)
                    }
                }
                .padding(14)
            }
        }
    }
}
