// ---
// title: QueuePopoverView
// description: Touch ID 1회 ON/OFF 토글 · 트랜잭션 아웃박스 클릭 승인 카드(개요·세션 ID·터미널 창 이름) · 키/기록 UI
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-18'
// ---
// [왜] 자동 Touch ID 팝업 없이 아웃박스 대기열에서 요청 개요·세션 ID·터미널 창 이름을 눈으로 확인하고,
//   Touch ID 1회로 켠 ON/OFF 토글 상태에서 마우스 클릭만으로 승인·거절할 수 있어야 한다.
// [동작] 상단 Touch ID ON/OFF 토글 제어 카드와 아웃박스 대기열·키 관리·영속 처리 기록 3개 탭을 렌더링한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 실행 시 토글·카드 메타데이터·클릭 승인으로 검증한다.
// [한계] macOS 14 이상 SwiftUI 데스크톱 레이아웃 전용이다.

import AppKit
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
                bannerView(text: errorBanner, isError: true) {
                    viewModel.errorBanner = nil
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 8)
            } else if let toast = viewModel.toastMessage {
                bannerView(text: toast, isError: false) {
                    viewModel.toastMessage = nil
                }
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
        .frame(width: 540, height: 640)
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
                        UnlockedElapsedLabel(unlockedAt: viewModel.unlockState.unlockedAt)
                    } else {
                        Text("토글 OFF — 승인·거절은 잠겨 있으며, 파일 클릭 Diff 확인과 리프레시는 읽기 전용으로 가능합니다.")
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
                    Text("파일 클릭 Diff 뷰어")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Picker("파일 뷰어", selection: $viewModel.viewerMode) {
                        ForEach(FileViewerMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .pickerStyle(.menu)
                    .labelsHidden()
                    .controlSize(.mini)
                    .frame(width: 142)
                    Spacer()
                }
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
                HStack(spacing: 6) {
                    Text("승인 대기 아웃박스 \(viewModel.pending.count)건")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        viewModel.refreshAll()
                    } label: {
                        if viewModel.isRefreshing {
                            ProgressView()
                                .controlSize(.mini)
                        } else {
                            Label("리프레시", systemImage: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(viewModel.isRefreshing)
                    .help("대기 중인 요청의 최신 수정 파일·1-depth 폭발 반경·요청 사유·연결 생존 여부를 새로고침합니다.")

                    Button("모두 거절") {
                        viewModel.rejectAll()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!viewModel.isActionEnabled)
                    .help(viewModel.isActionEnabled ? "대기 중인 모든 요청을 거절합니다." : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요.")

                    Button("모두 승인") {
                        viewModel.approveAll()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!viewModel.isActionEnabled)
                    .help(viewModel.isActionEnabled ? "대기 중인 모든 요청을 승인합니다." : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요.")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                Divider()

                if !viewModel.unlockState.isUnlocked {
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
                    Divider()
                }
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
        let actionsEnabled = viewModel.isActionEnabled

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
                Spacer()
                RequestElapsedLabel(
                    createdAt: item.createdAt,
                    highlightAfter30s: item.requestKind != .preConnectGate
                )
            }

            // 1. 요청 사유 (세션 LLM 한 줄 요약 / 최신 커밋)
            if !item.reasonSummary.isEmpty {
                metadataLine(icon: "text.bubble", label: "사유", value: item.reasonSummary)
            }
            // 2. 요청 개요 (저장소 + 명령)
            metadataLine(icon: "doc.text", label: "개요", value: item.overviewLine)
            // 3. 세션 ID
            metadataLine(icon: "person.badge.key", label: "세션", value: item.sessionID.isEmpty ? "미확인" : item.sessionID, monospaced: true)
            // 4. 터미널 창 이름
            metadataLine(icon: "macwindow", label: "창", value: item.terminalWindow.isEmpty ? "미확인" : item.terminalWindow)
            // 5. 피어 프로세스
            metadataLine(icon: "terminal", label: "프로세스", value: item.peer.displayLabel, muted: true)

            // 6. 수정 파일 및 폭발 반경 (참조하는 모든 파일 추적)
            if !item.blastRadius.isEmpty {
                blastRadiusDisclosure(item.blastRadius)
            }

            HStack(spacing: 6) {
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
                if let sessURL = validExternalURL(item.sessionLinkURL), item.sessionLinkURL != item.contextLinkURL {
                    Button {
                        NSWorkspace.shared.open(sessURL)
                    } label: {
                        Label("세션 로그", systemImage: "doc.text.magnifyingglass")
                            .font(.caption2)
                    }
                    .buttonStyle(.link)
                    .help(item.sessionLinkURL)
                }
                Spacer()
                Button {
                    viewModel.refresh(requestID: item.id)
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isRefreshing)
                .help("이 요청의 최신 수정 파일·1-depth 폭발 반경·요청 사유를 즉시 새로고침합니다.")

                Button("거절") {
                    viewModel.reject(requestID: item.id)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!actionsEnabled)
                .help(actionsEnabled ? "이 서명 요청을 거절합니다." : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요.")

                Button {
                    viewModel.approve(requestID: item.id)
                } label: {
                    let badge = item.blastRadius.buttonBadge
                    Text(badge.isEmpty ? "승인" : "승인 (\(badge))")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(!actionsEnabled)
                .help(
                    actionsEnabled
                        ? blastRadiusTooltip(item.blastRadius)
                        : "Touch ID 승인 토글이 OFF 상태입니다. 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요.\n\n" + blastRadiusTooltip(item.blastRadius)
                )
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
                                if !entry.blastRadiusSummary.isEmpty {
                                    Text("폭발 반경: \(entry.blastRadiusSummary)")
                                        .font(.caption2)
                                        .foregroundStyle(.orange)
                                        .lineLimit(1)
                                        .truncationMode(.tail)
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

    private func bannerView(text: String, isError: Bool, onDismiss: @escaping () -> Void) -> some View {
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

    private struct BlastDisplayRow: Identifiable {
        enum Kind {
            case modified(impact: BlastRadiusFileImpact, isGenerated: Bool)
            case reference(parentFile: String, ref: BlastRadiusReference)
            case emptyReference(parentFile: String)
        }
        let id: String
        let kind: Kind
    }

    private func flattenBlastRows(_ report: BlastRadiusReport) -> [BlastDisplayRow] {
        var rows: [BlastDisplayRow] = []
        rows.reserveCapacity(report.impacts.count * 2)
        for impact in report.impacts {
            let isGen = ApprovalSlicePolicy.isGeneratedPath(impact.modifiedFile)
            rows.append(
                BlastDisplayRow(
                    id: "mod::\(impact.modifiedFile)",
                    kind: .modified(impact: impact, isGenerated: isGen)
                )
            )
            if impact.references.isEmpty {
                rows.append(
                    BlastDisplayRow(
                        id: "noref::\(impact.modifiedFile)",
                        kind: .emptyReference(parentFile: impact.modifiedFile)
                    )
                )
            } else {
                for ref in impact.references {
                    rows.append(
                        BlastDisplayRow(
                            id: "ref::\(impact.modifiedFile)::\(ref.file)",
                            kind: .reference(parentFile: impact.modifiedFile, ref: ref)
                        )
                    )
                }
            }
        }
        return rows
    }

    private func blastRadiusDisclosure(_ report: BlastRadiusReport) -> some View {
        let slice = report.workSlice
        let flatRows = flattenBlastRows(report)
        return DisclosureGroup {
            VStack(alignment: .leading, spacing: 6) {
                if let guidance = slice.budgetGuidance {
                    HStack(alignment: .top, spacing: 5) {
                        Image(systemName: "scissors")
                            .font(.caption2)
                            .foregroundStyle(.red)
                        Text(guidance)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(6)
                    .background(RoundedRectangle(cornerRadius: 5).fill(Color.red.opacity(0.10)))
                }

                if slice.commits.count > 1 {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("분할 커밋 목록 (\(slice.commits.count)건 · 전수 표시)")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 2) {
                                ForEach(Array(slice.commits.enumerated()), id: \.offset) { _, commit in
                                    HStack(spacing: 4) {
                                        Text(commit.shortSHA)
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                        if let tag = commit.workTag {
                                            Text(tag.badgeLabel)
                                                .font(.caption2.monospaced().weight(.semibold))
                                                .foregroundStyle(.indigo)
                                        }
                                        Text(commit.subject)
                                            .font(.caption2)
                                            .lineLimit(1)
                                            .truncationMode(.tail)
                                        Spacer()
                                        Text("\(commit.humanFileCount)파일")
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(commit.exceedsBudget ? .red : .secondary)
                                    }
                                }
                            }
                        }
                        .frame(maxHeight: slice.commits.count > 4 ? 110 : .infinity)
                    }
                    .padding(.bottom, 2)
                }

                // Zero truncation: EVERY modified file, EVERY symbol, and EVERY 1-depth reference is listed explicitly in a flat LazyVStack.
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(flatRows) { row in
                            switch row.kind {
                            case let .modified(impact, isGen):
                                let prefix = isGen ? "G" : impact.changeKind.rawValue
                                let symPart = impact.modifiedSymbols.isEmpty
                                    ? (isGen ? "[generated]" : (impact.changeKind == .deleted ? "[삭제됨]" : ""))
                                    : "[\(impact.modifiedSymbols.joined(separator: ", "))]"
                                let renamePart = impact.oldPath.map { " ← \($0)" } ?? ""
                                blastFileLinkRow(
                                    report: report,
                                    relativePath: impact.modifiedFile,
                                    oldRelativePath: impact.oldPath,
                                    prefix: prefix,
                                    detail: symPart + renamePart,
                                    isReferenceOnly: false,
                                    matchedSymbols: impact.modifiedSymbols
                                )
                            case let .reference(_, ref):
                                blastFileLinkRow(
                                    report: report,
                                    relativePath: ref.file,
                                    oldRelativePath: nil,
                                    prefix: "  ↳",
                                    detail: ref.matchedSymbols.isEmpty ? "" : "(\(ref.matchedSymbols.joined(separator: ", ")))",
                                    isReferenceOnly: true,
                                    matchedSymbols: ref.matchedSymbols
                                )
                            case .emptyReference:
                                Text("    ↳ 1-depth 참조 파일 없음")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 240)
            }
            .padding(.top, 4)
        } label: {
            HStack(spacing: 5) {
                Image(systemName: report.isLargeChange() ? "exclamationmark.triangle.fill" : "burst.fill")
                    .font(.caption2)
                    .foregroundStyle(report.isLargeChange() ? .red : .orange)
                Text("폭발 반경(전수 \(report.modifiedFiles.count)수정·\(report.referencingFiles.count)참조): \(report.summaryLine)")
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                if report.isLargeChange() {
                    Text("분할 권장")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.red)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(Color.red.opacity(0.14)))
                }
            }
        }
        .padding(6)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(report.isLargeChange() ? Color.red.opacity(0.08) : Color.orange.opacity(0.08))
        )
    }

    private func blastFileLinkRow(
        report: BlastRadiusReport,
        relativePath: String,
        oldRelativePath: String?,
        prefix: String,
        detail: String = "",
        isReferenceOnly: Bool,
        matchedSymbols: [String] = []
    ) -> some View {
        let fileKey = "\(isReferenceOnly ? "ref" : "mod")::\(relativePath)"
        let isLoading = (viewModel.loadingBlastFileKey == fileKey)
        return HStack(spacing: 4) {
            Button {
                viewModel.openBlastFile(
                    report: report,
                    relativePath: relativePath,
                    oldRelativePath: oldRelativePath,
                    isReferenceOnly: isReferenceOnly,
                    matchedSymbols: matchedSymbols
                )
            } label: {
                HStack(spacing: 4) {
                    Text(prefix)
                        .font(.caption2.monospaced().weight(.bold))
                        .foregroundStyle(badgeColor(for: prefix))
                    Text(relativePath)
                        .font(.caption2.monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if !detail.isEmpty {
                        Text(detail)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    if isLoading {
                        ProgressView()
                            .controlSize(.mini)
                    }
                }
            }
            .buttonStyle(.link)
            .help("클릭 시 '\(viewModel.viewerMode.displayName)' 뷰어로 불변 Diff/파일 열기: \(relativePath)")
            Spacer(minLength: 2)
        }
    }

    private func badgeColor(for prefix: String) -> Color {
        switch prefix {
        case "A": return .green
        case "M": return .accentColor
        case "D": return .red
        case "R": return .purple
        case "G": return .secondary
        default: return .orange
        }
    }

    private func blastRadiusTooltip(_ report: BlastRadiusReport) -> String {
        guard !report.isEmpty else { return "이 서명 요청을 승인합니다." }
        var lines = [report.summaryLine]
        if let guidance = report.workSlice.budgetGuidance {
            lines.append(guidance)
        }
        let maxPreview = 10
        if !report.modifiedSymbols.isEmpty {
            let shown = report.modifiedSymbols.prefix(maxPreview).joined(separator: ", ")
            let suffix = report.modifiedSymbols.count > maxPreview ? " … (총 \(report.modifiedSymbols.count)개 — 아래 펼침에서 전수 확인)" : ""
            lines.append("수정 함수(\(report.modifiedSymbols.count)): \(shown)\(suffix)")
        }
        if !report.modifiedFiles.isEmpty {
            let shown = report.modifiedFiles.prefix(maxPreview).joined(separator: ", ")
            let suffix = report.modifiedFiles.count > maxPreview ? " … (총 \(report.modifiedFiles.count)개 — 아래 펼침에서 전수 확인)" : ""
            lines.append("수정 파일(\(report.modifiedFiles.count)): \(shown)\(suffix)")
        }
        if !report.referencingFiles.isEmpty {
            let shown = report.referencingFiles.prefix(maxPreview).joined(separator: ", ")
            let suffix = report.referencingFiles.count > maxPreview ? " … (총 \(report.referencingFiles.count)개 — 아래 펼침에서 전수 확인)" : ""
            lines.append("1-depth 참조(\(report.referencingFiles.count)): \(shown)\(suffix)")
        }
        return lines.joined(separator: "\n")
    }

    private func validExternalURL(_ raw: String) -> URL? {
        let safe = PeerProcessInspector.sanitizeLinkURL(raw)
        guard !safe.isEmpty else { return nil }
        return URL(string: safe)
    }

    private func linkButtonTitle(for url: URL) -> String {
        if url.scheme?.lowercased() == "file" {
            return "세션 로그"
        }
        if url.host?.lowercased().contains("github.com") == true {
            return "저장소 열기"
        }
        return "링크 열기"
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

/// Isolated 1 Hz leaf view so elapsed-time updates NEVER redraw the parent popover or blast-radius rows.
private struct UnlockedElapsedLabel: View {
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
        let secs = max(0, Int(now.timeIntervalSince(unlockedAt)))
        if secs < 60 { return "\(secs)초 전 켜짐" }
        let mins = secs / 60
        if mins < 60 { return "\(mins)분 전 켜짐" }
        return "\(mins / 60)시간 \(mins % 60)분 전 켜짐"
    }
}

/// Isolated 1 Hz leaf view for per-card elapsed seconds.
private struct RequestElapsedLabel: View {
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
