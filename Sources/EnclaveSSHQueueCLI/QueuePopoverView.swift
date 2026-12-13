// ---
// title: QueuePopoverView
// description: Touch ID 1회 잠금 해제 및 마우스 클릭 대기열 승인·거절·키 관리·감사 기록 SwiftUI 팝오버 UI
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] SSH 인증 요청이 들어올 때 방해 팝업 대신 메뉴바 팝오버에서 대기열 전체를 보고,
//   Touch ID로 1회 잠금 해제한 상태에서 마우스 클릭만으로 원하는 항목을 선택 승인·거절할 수 있어야 한다.
// [동작] 상단 Touch ID 잠금 해제 제어 패널과 대기열·키 관리·최근 처리 기록 3개 탭으로 구성된 네이티브 SwiftUI 화면을 렌더링한다.
// [확인] swift build 컴파일 및 enclave-ssh-queue serve 실행 시 메뉴바 팝오버 동작으로 확인한다.
// [한계] macOS 14 이상 SwiftUI 데스크톱 레이아웃 전용이다.

import EnclaveSSHQueueCore
import SwiftUI

enum PopoverTab: String, CaseIterable, Identifiable {
    case queue = "대기열"
    case keys = "키 관리"
    case history = "기록"

    var id: String { rawValue }
}

struct QueuePopoverView: View {
    @ObservedObject var viewModel: QueueViewModel
    let onQuit: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            headerSection
            Divider()
            unlockControlCard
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
        .frame(width: 440, height: 540)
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
                Text("Apple Secure Enclave · 클릭 승인 대기열")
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

    private var unlockControlCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            if viewModel.unlockState.isUnlocked {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Touch ID 승인 세션 열림")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.green)
                        Text("남은 시간 \(formatCountdown(viewModel.unlockState.remainingSeconds)) · 아래 목록에서 마우스 클릭으로 승인하세요.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("즉시 잠금") {
                        viewModel.lockNow()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                }
            } else {
                HStack(spacing: 8) {
                    Picker("세션 시간", selection: $viewModel.selectedDurationSeconds) {
                        Text("1분").tag(TimeInterval(60))
                        Text("3분").tag(TimeInterval(180))
                        Text("5분").tag(TimeInterval(300))
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 150)

                    Spacer()

                    Button {
                        viewModel.unlockWithTouchID()
                    } label: {
                        if viewModel.unlockState.isAuthenticating {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label("Touch ID로 잠금 해제", systemImage: "touchid")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.unlockState.isAuthenticating)
                }
                Text("요청은 팝업 없이 대기열에 쌓입니다. Touch ID 1회 승인 후 클릭으로 통과시키세요.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Toggle("창 닫을 때 즉시 잠금", isOn: $viewModel.lockOnClose)
                .font(.caption)
                .toggleStyle(.checkbox)
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(viewModel.unlockState.isUnlocked ? Color.green.opacity(0.08) : Color.secondary.opacity(0.08))
        )
    }

    private var tabPicker: some View {
        Picker("탭", selection: $viewModel.selectedTab) {
            Text("대기열 (\(viewModel.pending.count))").tag(PopoverTab.queue)
            Text("키 관리 (\(viewModel.keys.count))").tag(PopoverTab.keys)
            Text("기록 (\(viewModel.recentHistory.count))").tag(PopoverTab.history)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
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
                    Text("대기 요청 \(viewModel.pending.count)건")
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
                    Text("git push 또는 ssh 실행 시 요청이 여기에 쌓입니다.")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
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
        let canApprove = !item.requiresBiometry || viewModel.unlockState.isUnlocked

        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(item.payloadSummary.badgeTitle)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.accentColor.opacity(0.15)))
                Text(item.keyName)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(elapsed)초 경과")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(elapsed >= 30 ? .orange : .secondary)
            }

            Text(item.peer.displayLabel)
                .font(.caption.weight(.medium))
                .lineLimit(1)
                .truncationMode(.middle)

            Text(item.payloadSummary.detailText)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)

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
                .strokeBorder(Color.secondary.opacity(0.25), lineWidth: 1)
        )
    }

    private var keysTabView: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    TextField("새 키 이름 (예: github-auth)", text: $viewModel.newKeyName)
                        .textFieldStyle(.roundedBorder)
                    Button("생성") {
                        let trimmed = viewModel.newKeyName.trimmingCharacters(in: .whitespacesAndNewlines)
                        viewModel.createKey(name: trimmed, requiresBiometry: viewModel.newKeyRequiresBiometry)
                        viewModel.newKeyName = ""
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.newKeyName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                Toggle("Touch ID 필수 (Secure Enclave biometryCurrentSet)", isOn: $viewModel.newKeyRequiresBiometry)
                    .font(.caption)
                    .toggleStyle(.checkbox)
            }
            .padding(12)
            Divider()

            if viewModel.keys.isEmpty {
                VStack(spacing: 6) {
                    Spacer()
                    Text("등록된 Secure Enclave 키가 없습니다.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text("위에서 키를 생성하거나 'enclave-ssh-queue keygen --name github-auth'를 실행하세요.")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)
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
                                        Text(key.requiresBiometry ? "Touch ID" : "클릭 전용")
                                            .font(.caption2)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Capsule().fill(Color.secondary.opacity(0.15)))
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
                    Text("최근 처리 기록이 없습니다.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(viewModel.recentHistory) { entry in
                            HStack(alignment: .top) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(entry.outcome.label)
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(color(for: entry.outcome))
                                        Text(entry.keyName)
                                            .font(.caption.monospaced())
                                        Text(entry.payloadBadge)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(entry.peerLabel)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer()
                                Text(Self.timeFormatter.string(from: entry.timestamp))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.tertiary)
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
        let anyBiometry = viewModel.pending.contains { $0.requiresBiometry }
        return !anyBiometry || viewModel.unlockState.isUnlocked
    }

    private func color(for outcome: DecisionOutcome) -> Color {
        switch outcome {
        case .approved: return .green
        case .rejected: return .orange
        case .clientDisconnected: return .secondary
        case .signingFailed: return .red
        }
    }

    private func formatCountdown(_ totalSeconds: Int) -> String {
        let minutes = totalSeconds / 60
        let seconds = totalSeconds % 60
        return String(format: "%02d:%02d", minutes, seconds)
    }

    private static let timeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()
}
