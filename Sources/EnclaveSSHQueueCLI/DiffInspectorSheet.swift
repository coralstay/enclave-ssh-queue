// ---
// title: DiffInspectorSheet
// description: 독립 부동 리사이즈 가능 NSPanel Diff 뷰어 컨트롤러 및 사전 파싱 줄 기반 SwiftUI 읽기 전용 Diff 검사기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 540x640 일시 팝오버 내부의 모달 시트는 화면 우측 가장자리에서 잘리고, 승인 카드와 나란히 보거나
//   Touch ID 토글을 켠 채 여러 파일을 연속 검토할 수 없으며, 팝오버 1초 타이머에 휘말려 본문이 매초 재파싱된다.
// [동작] 독립 리사이즈 가능 부동 NSPanel(DiffInspectorWindowController)과 격리된 DiffInspectorState로
//   로딩 상태·인스펙터 내부 오류/토스트 배너·사전 파싱된 최대 3,000줄 LazyVStack·매칭 줄 점프·외부 뷰어 전환을 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS에서 팝오버 파일 클릭·Esc/Cmd+W 닫기·외부 뷰어 전환으로 검증한다.
// [한계] 3,000줄 또는 160KB를 넘는 초대형 Diff는 내장 창에서 앞부분만 표시하며 전체 보기는 외부 뷰어를 사용한다.

import AppKit
import EnclaveSSHQueueCore
import SwiftUI

@MainActor
final class DiffInspectorState: ObservableObject {
    enum Phase: Equatable {
        case idle
        case loading(relativePath: String, isReferenceOnly: Bool)
        case loaded(DiffPreviewPayload)
    }

    @Published var phase: Phase = .idle
    @Published var errorBanner: String?
    @Published var toastMessage: String?
    @Published var launchingMode: FileViewerMode?
    private var toastDismissTask: Task<Void, Never>?

    var activePayload: DiffPreviewPayload? {
        if case let .loaded(payload) = phase {
            return payload
        }
        return nil
    }

    func showLoading(relativePath: String, isReferenceOnly: Bool) {
        errorBanner = nil
        phase = .loading(relativePath: relativePath, isReferenceOnly: isReferenceOnly)
    }

    func showLoaded(_ payload: DiffPreviewPayload) {
        errorBanner = nil
        phase = .loaded(payload)
    }

    func showToast(_ message: String) {
        toastDismissTask?.cancel()
        toastMessage = message
        toastDismissTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_600_000_000)
            guard !Task.isCancelled else { return }
            if self?.toastMessage == message {
                self?.toastMessage = nil
            }
        }
    }

    func reset() {
        toastDismissTask?.cancel()
        toastDismissTask = nil
        phase = .idle
        errorBanner = nil
        toastMessage = nil
        launchingMode = nil
    }
}

final class DiffInspectorPanel: NSPanel {
    var onCancelKey: (() -> Void)?

    override func cancelOperation(_ sender: Any?) {
        if let onCancelKey {
            onCancelKey()
        } else {
            performClose(sender)
        }
    }
}

@MainActor
final class DiffInspectorWindowController: NSWindowController, NSWindowDelegate {
    private let state: DiffInspectorState
    private let onCloseCallback: () -> Void

    init(
        state: DiffInspectorState,
        onLaunchExternal: @escaping (FileViewerMode) -> Void,
        onCopyPath: @escaping () -> Void,
        onCopyDiff: @escaping () -> Void,
        onClose: @escaping () -> Void
    ) {
        self.state = state
        self.onCloseCallback = onClose

        let panel = DiffInspectorPanel(
            contentRect: NSRect(x: 0, y: 0, width: 820, height: 600),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        panel.title = "enclave-ssh-queue — 불변 Diff 검사기"
        panel.minSize = NSSize(width: 560, height: 380)
        panel.isReleasedWhenClosed = false
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]

        super.init(window: panel)
        panel.delegate = self
        panel.onCancelKey = { [weak self] in
            self?.closeAndNotify()
        }

        let rootView = DiffInspectorView(
            state: state,
            onLaunchExternal: onLaunchExternal,
            onCopyPath: onCopyPath,
            onCopyDiff: onCopyDiff,
            onClose: { [weak self] in
                self?.closeAndNotify()
            }
        )
        panel.contentViewController = NSHostingController(rootView: rootView)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    var isPanelVisible: Bool {
        window?.isVisible == true
    }

    func present(relativeTo anchorWindow: NSWindow?) {
        guard let panel = window else { return }
        if !panel.isVisible {
            position(panel: panel, relativeTo: anchorWindow)
        }
        NSApplication.shared.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }

    func closeAndNotify() {
        window?.orderOut(nil)
        onCloseCallback()
    }

    func windowWillClose(_ notification: Notification) {
        onCloseCallback()
    }

    private func position(panel: NSWindow, relativeTo anchorWindow: NSWindow?) {
        let screenFrame = (anchorWindow?.screen ?? NSScreen.main)?.visibleFrame
            ?? NSRect(x: 80, y: 80, width: 1280, height: 800)
        let panelSize = panel.frame.size
        var originX: CGFloat
        var originY: CGFloat

        if let anchorFrame = anchorWindow?.frame {
            // Place cleanly to the left of the menu-bar popover when space permits; otherwise clamp inside visibleFrame.
            let candidateLeft = anchorFrame.minX - panelSize.width - 12
            if candidateLeft >= screenFrame.minX + 8 {
                originX = candidateLeft
            } else {
                originX = max(screenFrame.minX + 12, min(anchorFrame.maxX - panelSize.width, screenFrame.maxX - panelSize.width - 12))
            }
            originY = max(screenFrame.minY + 12, min(anchorFrame.maxY - panelSize.height, screenFrame.maxY - panelSize.height - 12))
        } else {
            originX = screenFrame.midX - panelSize.width / 2
            originY = screenFrame.midY - panelSize.height / 2
        }
        panel.setFrameOrigin(NSPoint(x: originX, y: originY))
    }
}

struct DiffInspectorView: View {
    @ObservedObject var state: DiffInspectorState
    let onLaunchExternal: (FileViewerMode) -> Void
    let onCopyPath: () -> Void
    let onCopyDiff: () -> Void
    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            switch state.phase {
            case .idle:
                emptyIdleView
            case let .loading(relativePath, isRef):
                loadingView(relativePath: relativePath, isReferenceOnly: isRef)
            case let .loaded(payload):
                headerBar(for: payload)
                if let err = state.errorBanner {
                    inspectorBanner(text: err, isError: true) {
                        state.errorBanner = nil
                    }
                } else if let toast = state.toastMessage {
                    inspectorBanner(text: toast, isError: false) {
                        state.toastMessage = nil
                    }
                }
                if payload.isTruncated {
                    truncationNotice(for: payload)
                }
                Divider()
                diffBodyContent(for: payload)
            }
        }
        .frame(minWidth: 560, minHeight: 380)
    }

    private var emptyIdleView: some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "doc.text.magnifyingglass")
                .font(.title2)
                .foregroundStyle(.secondary)
            Text("팝오버에서 수정 파일 또는 1-depth 참조 파일을 클릭하면 불변 Diff가 표시됩니다.")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func loadingView(relativePath: String, isReferenceOnly: Bool) -> some View {
        VStack(spacing: 10) {
            Spacer()
            ProgressView()
                .controlSize(.regular)
            Text(isReferenceOnly ? "1-depth 참조 불변 스냅샷 불러오는 중…" : "불변 Git Diff 생성 중…")
                .font(.subheadline.weight(.medium))
            Text(relativePath)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .truncationMode(.middle)
                .padding(.horizontal, 24)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func headerBar(for payload: DiffPreviewPayload) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: payload.isReferenceOnly ? "arrow.turn.down.right" : "doc.text.magnifyingglass")
                    .foregroundStyle(payload.isReferenceOnly ? .orange : .accentColor)
                Text(payload.relativePath)
                    .font(.headline.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                if let oldPath = payload.oldRelativePath {
                    Text("← \(oldPath)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.purple)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                if payload.contentKind == .binaryFile {
                    Text("BINARY")
                        .font(.caption2.monospaced().weight(.semibold))
                        .foregroundStyle(.orange)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.orange.opacity(0.16)))
                } else if !payload.isReferenceOnly {
                    HStack(spacing: 6) {
                        Text("+\(payload.addedLines)")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(.green)
                        Text("-\(payload.deletedLines)")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(.red)
                    }
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.secondary.opacity(0.12)))
                } else {
                    Text("1-depth 참조 (읽기 전용)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.orange)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.orange.opacity(0.14)))
                }
            }

            HStack(spacing: 6) {
                Text(immutableRangeLabel(for: payload))
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer()
                Button {
                    onLaunchExternal(.vscode)
                } label: {
                    if state.launchingMode == .vscode {
                        ProgressView().controlSize(.mini)
                    } else {
                        Label("VS Code", systemImage: "chevron.left.forwardslash.chevron.right")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(state.launchingMode != nil)
                .help("Visual Studio Code에서 읽기 전용 불변 스냅샷 Diff로 엽니다.")

                Button {
                    onLaunchExternal(.itermNvim)
                } label: {
                    if state.launchingMode == .itermNvim {
                        ProgressView().controlSize(.mini)
                    } else {
                        Label("iTerm2 + nvim", systemImage: "terminal")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(state.launchingMode != nil || payload.contentKind == .binaryFile)
                .help("iTerm2 새 탭에서 Neovim 읽기 전용 모드(nvim --clean -n -M -d -R)로 엽니다.")

                Button {
                    onCopyDiff()
                } label: {
                    Label("Diff 복사", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(payload.diffText.isEmpty || payload.contentKind == .binaryFile)
                .help("현재 표시된 Diff 텍스트 전체를 클립보드에 복사합니다.")

                Button {
                    onCopyPath()
                } label: {
                    Label("경로 복사", systemImage: "doc.on.doc")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("닫기") {
                    onClose()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(12)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func inspectorBanner(text: String, isError: Bool, onDismiss: @escaping () -> Void) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? .red : .green)
            Text(text)
                .font(.caption)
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
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(isError ? Color.red.opacity(0.12) : Color.green.opacity(0.12))
    }

    private func truncationNotice(for payload: DiffPreviewPayload) -> some View {
        HStack(spacing: 6) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(.orange)
            Text("내장 미리보기 상한 도달 (\(payload.parsedLines.count) / \(payload.totalLineCount)줄 표시 중) — 전체 Diff는 상단 VS Code 또는 iTerm2 + nvim 버튼으로 확인하세요.")
                .font(.caption2)
                .foregroundStyle(.primary)
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color.orange.opacity(0.12))
    }

    @ViewBuilder
    private func diffBodyContent(for payload: DiffPreviewPayload) -> some View {
        if let err = payload.errorMessage {
            VStack(spacing: 8) {
                Spacer()
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                Text(err)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if payload.contentKind == .binaryFile {
            VStack(spacing: 10) {
                Spacer()
                Image(systemName: "doc.zipper")
                    .font(.system(size: 32))
                    .foregroundStyle(.orange)
                Text("바이너리 파일은 텍스트 Diff를 표시할 수 없습니다.")
                    .font(.subheadline.weight(.medium))
                Text("상단 VS Code 버튼 또는 기본 텍스트 앱 대신 원본 도구로 확인하세요.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollViewReader { proxy in
                VStack(spacing: 0) {
                    if !payload.matchedLineNumbers.isEmpty {
                        matchedLineJumpBar(lines: payload.matchedLineNumbers) { targetLine in
                            withAnimation(.easeInOut(duration: 0.15)) {
                                proxy.scrollTo(targetLine, anchor: .center)
                            }
                        }
                        Divider()
                    }
                    ScrollView([.vertical, .horizontal]) {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(payload.parsedLines) { line in
                                HStack(alignment: .firstTextBaseline, spacing: 8) {
                                    Text(line.lineNumberLabel)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(.tertiary)
                                        .frame(minWidth: 44, alignment: .trailing)
                                    Text(line.text.isEmpty ? " " : line.text)
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(lineForeground(style: line.style))
                                        .textSelection(.enabled)
                                    Spacer(minLength: 8)
                                }
                                .id(line.id)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 1)
                                .frame(minWidth: 540, alignment: .leading)
                                .background(lineBackground(style: line.style))
                            }
                        }
                        .padding(.vertical, 6)
                    }
                    .background(Color(nsColor: .textBackgroundColor))
                }
                .onAppear {
                    if let firstMatch = payload.firstMatchedLine {
                        DispatchQueue.main.async {
                            proxy.scrollTo(firstMatch, anchor: .center)
                        }
                    }
                }
                .onChange(of: payload.id) { _, _ in
                    if let firstMatch = payload.firstMatchedLine {
                        DispatchQueue.main.async {
                            proxy.scrollTo(firstMatch, anchor: .center)
                        }
                    }
                }
            }
        }
    }

    private func matchedLineJumpBar(lines: [Int], onJump: @escaping (Int) -> Void) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                Text("매칭 줄 (\(lines.count)곳):")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.orange)
                ForEach(Array(lines.prefix(20)), id: \.self) { lineNum in
                    Button("L\(lineNum)") {
                        onJump(lineNum)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 5)
        }
        .background(Color.orange.opacity(0.08))
    }

    private func immutableRangeLabel(for payload: DiffPreviewPayload) -> String {
        if payload.headRef == DiffViewerLauncher.stagedHeadSentinel {
            return "불변 범위: \(shortRef(payload.baseRef.isEmpty ? "ROOT" : payload.baseRef)) → 스테이지 인덱스"
        }
        if payload.baseRef.isEmpty {
            return "불변 범위: 초기 커밋(ROOT) → \(shortRef(payload.headRef))"
        }
        return "불변 범위: \(shortRef(payload.baseRef))..\(shortRef(payload.headRef))"
    }

    private func shortRef(_ ref: String) -> String {
        ref.count >= 40 ? String(ref.prefix(7)) : ref
    }

    private func lineForeground(style: DiffLineStyle) -> Color {
        switch style {
        case .added: return .green
        case .deleted: return .red
        case .hunkHeader: return .indigo
        case .fileHeader: return .secondary
        case .matchedReference: return .primary
        case .normal: return .primary
        }
    }

    private func lineBackground(style: DiffLineStyle) -> Color {
        switch style {
        case .added: return Color.green.opacity(0.11)
        case .deleted: return Color.red.opacity(0.11)
        case .hunkHeader: return Color.indigo.opacity(0.10)
        case .fileHeader: return Color.secondary.opacity(0.06)
        case .matchedReference: return Color.orange.opacity(0.18)
        case .normal: return Color.clear
        }
    }
}
