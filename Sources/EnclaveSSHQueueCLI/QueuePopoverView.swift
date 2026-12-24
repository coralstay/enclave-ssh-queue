// ---
// title: QueuePopoverView
// description: 메뉴바 팝오버 최상위 셸 (헤더 · Touch ID 1회 ON/OFF 토글 카드 · 배너 · 탭 전환기 · 푸터)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-24'
// ---
// [왜] 964줄·중첩 깊이 11의 단일 팝오버 뷰를 최상위 셸, 대기열 탭, 폭발 반경 섹션, 키·기록 탭으로
//   분해해 SwiftUI 중첩 깊이와 화면 수정 범위를 낮춘다.
// [동작] Touch ID ON/OFF 토글 제어 카드, 오류/알림 배너, 아웃박스·키 관리·감사 기록 3개 탭 전환을 렌더링한다.
// [확인] swift build 컴파일과 호스트 macOS 메뉴바 실행 시 토글·탭 전환으로 검증한다.
// [한계] macOS 14 이상 SwiftUI 데스크톱 레이아웃 전용이다.

import EnclaveSSHQueueCore
import SwiftUI

enum PopoverTab: String, CaseIterable, Identifiable {
    case queue = "아웃박스"
    case keys = "키 관리"
    case history = "감사 기록"

    var id: String { rawValue }
}

struct QueuePopoverView: View {
    @ObservedObject var viewModel: QueueViewModel
    let onQuit: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            PopoverHeaderView(viewModel: viewModel)
            Divider()
            ToggleControlCardView(viewModel: viewModel)
                .padding(12)
            activeBannerSection
            tabPicker
                .padding(.horizontal, 12)
                .padding(.bottom, 8)
            Divider()
            contentArea
            Divider()
            PopoverFooterView(socketPath: viewModel.socketPath, onQuit: onQuit)
        }
        .frame(width: 540, height: 640)
    }

    @ViewBuilder
    private var activeBannerSection: some View {
        if let errorBanner = viewModel.errorBanner {
            PopoverBannerView(text: errorBanner, isError: true) {
                viewModel.errorBanner = nil
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 8)
        } else if let toast = viewModel.toastMessage {
            PopoverBannerView(text: toast, isError: false) {
                viewModel.toastMessage = nil
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 8)
        }
    }

    private var tabPicker: some View {
        Picker("탭", selection: $viewModel.selectedTab) {
            Text("아웃박스 (\(viewModel.pending.count))").tag(PopoverTab.queue)
            Text("키 관리 (\(viewModel.keys.count))").tag(PopoverTab.keys)
            Text("감사 기록 (\(viewModel.totalHistoryCount))").tag(PopoverTab.history)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .onChange(of: viewModel.selectedTab) { _, nextTab in
            if nextTab == .keys {
                viewModel.reloadKeys()
            } else if nextTab == .history {
                viewModel.reloadSelectedHistoryDay()
            }
        }
    }

    @ViewBuilder
    private var contentArea: some View {
        switch viewModel.selectedTab {
        case .queue:
            QueuePendingTabView(viewModel: viewModel)
        case .keys:
            QueueKeysTabView(viewModel: viewModel)
        case .history:
            QueueHistoryTabView(viewModel: viewModel)
        }
    }
}

private struct PopoverHeaderView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        HStack {
            headerTitleBlock
            Spacer()
            copySocketButton
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var headerTitleBlock: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Image(systemName: viewModel.unlockState.isUnlocked ? "lock.open.fill" : "lock.shield.fill")
                    .foregroundStyle(viewModel.unlockState.isUnlocked ? .green : .accentColor)
                Text("enclave-ssh-queue")
                    .font(.headline)
            }
            Text("Apple Secure Enclave · 트랜잭션 아웃박스 · Touch ID 토글")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var copySocketButton: some View {
        Button {
            viewModel.copyToClipboard(
                "export SSH_AUTH_SOCK=\"\(viewModel.socketPath)\"",
                toast: "SSH_AUTH_SOCK 환경변수 명령을 복사했습니다."
            )
        } label: {
            Label("소켓 복사", systemImage: "doc.on.doc")
                .font(.caption)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }
}

private struct ToggleControlCardView: View {
    @ObservedObject var viewModel: QueueViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            toggleHeaderRow
            toggleOptionsBlock
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(viewModel.unlockState.isUnlocked ? Color.green.opacity(0.09) : Color.secondary.opacity(0.08))
        )
    }

    private var toggleHeaderRow: some View {
        HStack(spacing: 10) {
            toggleStatusColumn
            Spacer()
            toggleActionButton
        }
    }

    private var toggleStatusColumn: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Circle()
                    .fill(viewModel.unlockState.isUnlocked ? Color.green : Color.secondary.opacity(0.5))
                    .frame(width: 8, height: 8)
                Text(viewModel.unlockState.isUnlocked ? "Touch ID 승인 토글 ON" : "Touch ID 승인 토글 OFF")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(viewModel.unlockState.isUnlocked ? .green : .primary)
            }
            if viewModel.unlockState.isUnlocked {
                UnlockedElapsedLabel(unlockedAt: viewModel.unlockState.unlockedAt)
            } else {
                Text("토글 OFF — 승인·거절은 잠겨 있으며, 파일 클릭 Diff 확인과 리프레시는 읽기 전용으로 가능합니다.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var toggleActionButton: some View {
        if viewModel.unlockState.isUnlocked {
            Button {
                viewModel.disableToggle()
            } label: {
                Label("토글 OFF", systemImage: "lock.fill")
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
        } else {
            Button {
                viewModel.enableToggleWithTouchID()
            } label: {
                unlockButtonLabel
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.unlockState.isAuthenticating)
            .controlSize(.small)
        }
    }

    @ViewBuilder
    private var unlockButtonLabel: some View {
        if viewModel.unlockState.isAuthenticating {
            ProgressView()
                .controlSize(.small)
        } else {
            Label("Touch ID로 켜기", systemImage: "touchid")
        }
    }

    private var toggleOptionsBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 14) {
                Toggle("화면 잠금·잠자기 시 자동 OFF", isOn: $viewModel.lockOnScreenLock)
                    .font(.caption)
                    .toggleStyle(.checkbox)
                Toggle("창 닫을 때 자동 OFF", isOn: $viewModel.lockOnClose)
                    .font(.caption)
                    .toggleStyle(.checkbox)
                Spacer()
            }
            HStack(spacing: 6) {
                Text("파일 클릭 Diff 뷰어: P4Merge (불변 0400 스냅샷)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
            }
        }
    }
}

private struct PopoverBannerView: View {
    let text: String
    let isError: Bool
    let onDismiss: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? .red : .green)
            Text(text)
                .font(.caption)
                .lineLimit(4)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(isError ? Color.red.opacity(0.12) : Color.green.opacity(0.12))
        )
    }
}

private struct PopoverFooterView: View {
    let socketPath: String
    let onQuit: () -> Void

    var body: some View {
        HStack {
            Text(socketPath)
                .font(.caption2.monospaced())
                .foregroundStyle(.tertiary)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer()
            Button("종료") {
                onQuit()
            }
            .buttonStyle(.borderless)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }
}
