// ---
// title: QueuePopoverView
// description: Touch ID 1회 ON/OFF 토글 · 트랜잭션 아웃박스 클릭 승인 카드(개요·세션 ID·터미널 창 이름) · 키/기록 UI
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-17'
// ---
// [왜] 자동 Touch ID 팝업 없이 아웃박스 대기열에서 요청 개요·세션 ID·터미널 창 이름을 눈으로 확인하고,
//   Touch ID 1회로 켠 ON/OFF 토글 상태에서 마우스 클릭만으로 승인·거절할 수 있어야 한다.
// [동작] 상단 Touch ID ON/OFF 토글 제어 카드와 아웃박스 대기열·키 관리·영속 처리 기록 3개 탭을 렌더링한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 실행 시 토글·카드 메타데이터·클릭 승인으로 검증한다.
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
            headerSection
            Divider()
            toggleControlCard
                .padding(12)
            if let errorBanner = viewModel.errorBanner {
                bannerView(text: errorBanner, isError: true)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 8)
            } else if let toast = viewModel.toastMessage {
                bannerView(text: toast, isError: false)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 8)
            }
            tabPicker
                .padding(.horizontal, 12)
                .padding(.bottom, 8)
            Divider()
            contentArea
            Divider()
            footerSection
        }
        .frame(width: 490, height: 600)
    }

    private var headerSection: some View {
        HStack {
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
            Spacer()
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
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var toggleControlCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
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
                        Text("\(unlockedElapsedText) · 직접 끌 때까지 유지되며, 아래 마우스 클릭으로만 서명됩니다.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("요청은 팝업 없이 아웃박스에 쌓입니다. Touch ID 1회로 켜고 클릭 승인하세요.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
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
                        if viewModel.unlockState.isAuthenticating {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label("Touch ID로 켜기", systemImage: "touchid")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.unlockState.isAuthenticating)
                    .controlSize(.small)
                }
            }

            HStack(spacing: 14) {
                Toggle("화면 잠금·잠자기 시 자동 OFF", isOn: $viewModel.lockOnScreenLock)
                    .font(.caption)
                    .toggleStyle(.checkbox)
                Toggle("창 닫을 때 자동 OFF", isOn: $viewModel.lockOnClose)
                    .font(.caption)
                    .toggleStyle(.checkbox)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(viewModel.unlockState.isUnlocked ? Color.green.opacity(0.09) : Color.secondary.opacity(0.08))
        )
    }

    private var tabPicker: some View {
        Picker("탭", selection: $viewModel.selectedTab) {
            Text("아웃박스 (\(viewModel.pending.count))").tag(PopoverTab.queue)
            Text("키 관리 (\(viewModel.keys.count))").tag(PopoverTab.keys)
            Text("감사 기록 (\(viewModel.recentHistory.count))").tag(PopoverTab.history)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .onChange(of: viewModel.selectedTab) { _, nextTab in
            if nextTab == .keys {
                viewModel.reloadKeys()
            }
        }
    }

    @ViewBuilder
    private var contentArea: some View {
        switch viewModel.selectedTab {
        case .queue:
            queueTabView
        case .keys:
            keysTabView
        case .history:
            historyTabView
        }
    }

    private var queueTabView: some View {
        VStack(spacing: 0) {
            if !viewModel.pending.isEmpty {
                HStack {
                    Text("승인 대기 아웃박스 \(viewModel.pending.count)건")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("모두 거절") {
                        viewModel.rejectAll()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("모두 승인") {
                        viewModel.approveAll()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!canApproveAll)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                Divider()
            }

            if viewModel.pending.isEmpty {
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
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(viewModel.pending) { item in
                            pendingRequestRow(item)
                        }
                    }
                    .padding(12)
                }
            }
        }
    }

    private func pendingRequestRow(_ item: PendingSignRequest) -> some View {
        let elapsed = max(0, Int(viewModel.now.timeIntervalSince(item.createdAt)))
        let canApprove = !item.approvalPolicy.requiresUnlockedSession || viewModel.unlockState.isUnlocked

        return VStack(alignment: .leading, spacing: 6) {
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
                Spacer()
                Text("\(elapsed)초 경과")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(elapsed >= 30 ? .orange : .secondary)
            }

            // 1. 요청 개요 (저장소 + 명령)
            metadataLine(icon: "doc.text", label: "개요", value: item.overviewLine)
            // 2. 세션 ID
            metadataLine(icon: "person.badge.key", label: "세션", value: item.sessionID.isEmpty ? "미확인" : item.sessionID, monospaced: true)
            // 3. 터미널 창 이름
            metadataLine(icon: "macwindow", label: "창", value: item.terminalWindow.isEmpty ? "미확인" : item.terminalWindow)
            // 4. 피어 프로세스
            metadataLine(icon: "terminal", label: "프로세스", value: item.peer.displayLabel, muted: true)

            HStack {
                Spacer()
                Button("거절") {
                    viewModel.reject(requestID: item.id)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("승인") {
                    viewModel.approve(requestID: item.id)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(!canApprove)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.secondary.opacity(0.28), lineWidth: 1)
        )
    }

    private func metadataLine(
        icon: String,
        label: String,
        value: String,
        monospaced: Bool = false,
        muted: Bool = false
    ) -> some View {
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

    private var keysTabView: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    TextField("새 키 이름 (예: git-signing, ai-antigravity)", text: $viewModel.newKeyName)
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
                Picker("승인 정책", selection: $viewModel.newKeyPolicy) {
                    Text("사람 (Touch ID 토글+클릭)").tag(KeyApprovalPolicy.toggleClick)
                    Text("AI 에이전트 (자동 서명+감사)").tag(KeyApprovalPolicy.autoSign)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            .padding(12)
            Divider()

            if viewModel.keys.isEmpty {
                VStack(spacing: 6) {
                    Spacer()
                    Text("등록된 Secure Enclave 키가 없습니다.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(viewModel.keys) { key in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(key.name)
                                            .font(.subheadline.weight(.semibold))
                                        Text(key.approvalPolicy.displayBadge)
                                            .font(.caption2)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(
                                                Capsule().fill(
                                                    key.approvalPolicy == .autoSign
                                                        ? Color.blue.opacity(0.15)
                                                        : Color.green.opacity(0.15)
                                                )
                                            )
                                    }
                                    Text(key.fingerprint)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                Spacer()
                                Button("공개키 복사") {
                                    viewModel.copyToClipboard(
                                        key.publicKeyOpenSSH,
                                        toast: "'\(key.name)' OpenSSH 공개키를 복사했습니다."
                                    )
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            .padding(8)
                            .background(
                                RoundedRectangle(cornerRadius: 8)
                                    .strokeBorder(Color.secondary.opacity(0.2), lineWidth: 1)
                            )
                        }
                    }
                    .padding(12)
                }
            }
        }
    }

    private var historyTabView: some View {
        Group {
            if viewModel.recentHistory.isEmpty {
                VStack {
                    Spacer()
                    Text("영속 아웃박스 처리 기록이 없습니다.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(viewModel.recentHistory) { entry in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(entry.outcome.label)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(color(for: entry.outcome))
                                    Text(entry.keyName)
                                        .font(.caption.monospaced())
                                    Text(entry.payloadBadge)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Text(Self.timeFormatter.string(from: entry.timestamp))
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.tertiary)
                                }
                                if !entry.overviewText.isEmpty {
                                    Text(entry.overviewText)
                                        .font(.caption2)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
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
                                }
                            }
                            .padding(8)
                            .background(
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(Color.secondary.opacity(0.06))
                            )
                        }
                    }
                    .padding(12)
                }
            }
        }
    }

    private var footerSection: some View {
        HStack {
            Text(viewModel.socketPath)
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

    private func bannerView(text: String, isError: Bool) -> some View {
        HStack(spacing: 6) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? .red : .green)
            Text(text)
                .font(.caption)
                .lineLimit(2)
            Spacer()
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(isError ? Color.red.opacity(0.12) : Color.green.opacity(0.12))
        )
    }

    private var canApproveAll: Bool {
        guard !viewModel.pending.isEmpty else { return false }
        let anyLockedKey = viewModel.pending.contains { $0.approvalPolicy.requiresUnlockedSession }
        return !anyLockedKey || viewModel.unlockState.isUnlocked
    }

    private var unlockedElapsedText: String {
        guard let unlockedAt = viewModel.unlockState.unlockedAt else {
            return "켜짐"
        }
        let secs = max(0, Int(viewModel.now.timeIntervalSince(unlockedAt)))
        if secs < 60 { return "\(secs)초 전 켜짐" }
        let mins = secs / 60
        if mins < 60 { return "\(mins)분 전 켜짐" }
        return "\(mins / 60)시간 \(mins % 60)분 전 켜짐"
    }

    private func color(for outcome: DecisionOutcome) -> Color {
        switch outcome {
        case .approved: return .green
        case .autoApproved: return .blue
        case .rejected: return .orange
        case .clientDisconnected, .abortedOnRestart: return .secondary
        case .signingFailed: return .red
        }
    }

    private static let timeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()
}
