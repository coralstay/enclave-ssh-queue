// ---
// title: QueueViewModel
// description: SwiftUI 메뉴바 아웃박스·Touch ID 토글 UI와 ApprovalQueueCoordinator 액터를 연결하는 MainActor 상태 브리지
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-18'
// ---
// [왜] 백그라운드 아웃박스·소켓 스냅샷과 1초 경과 타이머를 안전하게 MainActor로 전달하고,
//   Touch ID 토글 ON/OFF·인증 완료 후 팝오버 복원·화면 잠금 자동 OFF를 일관되게 제어해야 한다.
// [동작] coordinator 옵저버를 등록하고 토글 켜기/끄기·개별/일괄 승인·거절·키 생성(정책 선택)·클립보드 복사 액션을 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 실행 시 토글·대기열·기록 갱신으로 검증한다.
// [한계] macOS AppKit(NSPasteboard)과 SwiftUI Combine 환경에서만 동작한다.

import AppKit
import Combine
import EnclaveSSHQueueCore
import Foundation

@MainActor
final class QueueViewModel: ObservableObject {
    @Published var pending: [PendingSignRequest] = []
    @Published var recentHistory: [AuditLogEntry] = []
    @Published var keys: [ManagedKeyMetadata] = []
    @Published var unlockState = UnlockSessionState(
        isUnlocked: false,
        isAuthenticating: false,
        isToggleMode: true
    )
    @Published var lockOnScreenLock: Bool = true
    @Published var lockOnClose: Bool = false
    @Published var selectedTab: PopoverTab = .queue
    @Published var newKeyName: String = ""
    @Published var newKeyPolicy: KeyApprovalPolicy = .toggleClick
    @Published var errorBanner: String?
    @Published var toastMessage: String?
    @Published var isRefreshing: Bool = false
    @Published var viewerMode: FileViewerMode = {
        let saved = UserDefaults.standard.string(forKey: "enclave_ssh_queue.file_viewer_mode")
        return saved.flatMap(FileViewerMode.init(rawValue:)) ?? .builtinDiff
    }() {
        didSet {
            UserDefaults.standard.set(viewerMode.rawValue, forKey: "enclave_ssh_queue.file_viewer_mode")
        }
    }
    @Published var activeDiffPreview: DiffPreviewPayload?
    @Published var now = Date()

    let socketPath: String
    let outboxPath: String
    private let coordinator: ApprovalQueueCoordinator
    private let keyStore: SecureEnclaveKeyStore
    private var observerID: UUID?
    private var ticker: Timer?
    private var onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)?
    private var onUnlockCompleted: (() -> Void)?

    init(
        coordinator: ApprovalQueueCoordinator,
        keyStore: SecureEnclaveKeyStore,
        socketPath: String,
        outboxPath: String,
        onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)? = nil,
        onUnlockCompleted: (() -> Void)? = nil
    ) {
        self.coordinator = coordinator
        self.keyStore = keyStore
        self.socketPath = socketPath
        self.outboxPath = outboxPath
        self.onMenuBarStateChange = onMenuBarStateChange
        self.onUnlockCompleted = onUnlockCompleted
        self.keys = keyStore.listKeys()

        Task { [weak self] in
            guard let self else { return }
            let id = await self.coordinator.addObserver { [weak self] snapshot in
                Task { @MainActor [weak self] in
                    self?.apply(snapshot: snapshot)
                }
            }
            self.observerID = id
        }

        self.ticker = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.tick()
            }
        }
    }

    func shutdown() {
        ticker?.invalidate()
        ticker = nil
        if let observerID {
            let coord = coordinator
            Task { await coord.removeObserver(observerID) }
        }
    }

    func handlePopoverClosed() {
        if QueueActionPolicy.shouldAutoLockOnPopoverClose(unlockState: unlockState, lockOnClose: lockOnClose) {
            disableToggle(reasonToast: "창이 닫혀 승인 토글을 OFF로 전환했습니다.")
        }
    }

    func handleScreenLockedOrSlept() {
        if QueueActionPolicy.shouldAutoLockOnScreenEvent(unlockState: unlockState, lockOnScreenLock: lockOnScreenLock) {
            disableToggle(reasonToast: "화면 잠금 감지로 승인 토글을 자동 OFF 했습니다.")
        }
    }

    func enableToggleWithTouchID() {
        errorBanner = nil
        Task {
            do {
                _ = try await coordinator.unlockToggle()
                showToast("Touch ID 인증 완료 — 승인 토글 ON (직접 끌 때까지 유지)")
                onUnlockCompleted?()
            } catch {
                errorBanner = describe(error)
            }
        }
    }

    func disableToggle(reasonToast: String = "승인 토글을 OFF로 잠갔습니다.") {
        errorBanner = nil
        Task {
            await coordinator.lockNow()
            showToast(reasonToast)
        }
    }

    var isActionEnabled: Bool {
        QueueActionPolicy.evaluate(action: .approve, unlockState: unlockState, isRefreshing: isRefreshing).isAllowed
    }

    func approve(requestID: UUID) {
        errorBanner = nil
        if let blocked = QueueActionPolicy.evaluate(action: .approve, unlockState: unlockState).blockedReason {
            errorBanner = blocked
            return
        }
        Task {
            let result = await coordinator.approve(requestID: requestID)
            switch result {
            case .success:
                showToast("서명 요청을 승인했습니다.")
            case .failure(.sessionLocked):
                errorBanner = QueueActionPolicy.toggleOffGuidance
            case let .failure(.signingFailed(detail)):
                errorBanner = "서명 실패: \(detail)"
            case .failure(.requestNotFound):
                errorBanner = "이미 처리되었거나 클라이언트가 종료한 요청입니다."
            }
        }
    }

    func reject(requestID: UUID) {
        errorBanner = nil
        if let blocked = QueueActionPolicy.evaluate(action: .reject, unlockState: unlockState).blockedReason {
            errorBanner = blocked
            return
        }
        Task {
            await coordinator.reject(requestID: requestID)
            showToast("서명 요청을 거절했습니다.")
        }
    }

    func approveAll() {
        errorBanner = nil
        if let blocked = QueueActionPolicy.evaluate(action: .approveAll, unlockState: unlockState).blockedReason {
            errorBanner = blocked
            return
        }
        Task {
            let result = await coordinator.approveAll()
            if result.locked {
                errorBanner = QueueActionPolicy.toggleOffGuidance
            } else if result.failed > 0 {
                errorBanner = "승인 \(result.approved)건, 실패 \(result.failed)건"
            } else if result.approved > 0 {
                showToast("아웃박스 대기 요청 \(result.approved)건을 모두 승인했습니다.")
            }
        }
    }

    func rejectAll() {
        errorBanner = nil
        if let blocked = QueueActionPolicy.evaluate(action: .rejectAll, unlockState: unlockState).blockedReason {
            errorBanner = blocked
            return
        }
        Task {
            await coordinator.rejectAll()
            showToast("대기 중인 요청을 모두 거절했습니다.")
        }
    }

    /// Read-only refresh (allowed even while Touch ID toggle is OFF): recomputes latest 1-depth blast radius,
    /// latest LLM/Git 1-line reason summary, iTerm2 title, and prunes any exited peer cleanly.
    func refreshAll(silent: Bool = false) {
        guard !isRefreshing else { return }
        guard !pending.isEmpty else {
            if !silent {
                showToast("새로고침할 대기 요청이 없습니다.")
            }
            return
        }
        isRefreshing = true
        Task {
            defer { isRefreshing = false }
            let result = await coordinator.refreshPending(requestID: nil)
            if !silent {
                if result.prunedCount > 0 {
                    showToast("아웃박스 \(result.refreshedCount)건 새로고침 · 종료된 요청 \(result.prunedCount)건 정리")
                } else if result.refreshedCount > 0 {
                    showToast("아웃박스 \(result.refreshedCount)건의 폭발 반경·요청 사유를 새로고침했습니다.")
                }
            }
        }
    }

    func refresh(requestID: UUID) {
        guard !isRefreshing else { return }
        isRefreshing = true
        Task {
            defer { isRefreshing = false }
            let result = await coordinator.refreshPending(requestID: requestID)
            if result.prunedCount > 0 {
                showToast("이미 종료된 요청을 정리했습니다.")
            } else if result.refreshedCount > 0 {
                showToast("최신 1-depth 폭발 반경·요청 사유를 새로고침했습니다.")
            }
        }
    }

    func createKey(name: String, policy: KeyApprovalPolicy) {
        errorBanner = nil
        do {
            let created = try keyStore.createKey(name: name, approvalPolicy: policy)
            keys = keyStore.listKeys()
            copyToClipboard(
                created.publicKeyOpenSSH,
                toast: "키 '\(created.name)' (\(policy.displayBadge)) 생성 및 공개키 복사 완료"
            )
        } catch {
            errorBanner = describe(error)
        }
    }

    func reloadKeys() {
        do {
            try keyStore.reload()
            keys = keyStore.listKeys()
        } catch {
            errorBanner = describe(error)
        }
    }

    func openBlastFile(
        report: BlastRadiusReport,
        relativePath: String,
        isReferenceOnly: Bool,
        matchedSymbols: [String] = [],
        overrideMode: FileViewerMode? = nil
    ) {
        let mode = overrideMode ?? viewerMode
        errorBanner = nil
        if mode == .builtinDiff {
            Task.detached(priority: .userInitiated) {
                let preview = DiffViewerLauncher.buildPreview(
                    repoRoot: report.repoRoot,
                    relativePath: relativePath,
                    baseRef: report.baseRef,
                    headRef: report.headRef,
                    isReferenceOnly: isReferenceOnly,
                    matchedSymbols: matchedSymbols
                )
                await MainActor.run { [weak self] in
                    self?.activeDiffPreview = preview
                }
            }
            return
        }

        Task.detached(priority: .userInitiated) {
            var matchedLine: Int?
            if isReferenceOnly && !matchedSymbols.isEmpty {
                let preview = DiffViewerLauncher.buildPreview(
                    repoRoot: report.repoRoot,
                    relativePath: relativePath,
                    baseRef: report.baseRef,
                    headRef: report.headRef,
                    isReferenceOnly: true,
                    matchedSymbols: matchedSymbols
                )
                matchedLine = preview.firstMatchedLine
            }
            let result = DiffViewerLauncher.launchExternal(
                mode: mode,
                repoRoot: report.repoRoot,
                relativePath: relativePath,
                baseRef: report.baseRef,
                headRef: report.headRef,
                isReferenceOnly: isReferenceOnly,
                matchedLine: matchedLine
            )
            await MainActor.run { [weak self] in
                switch result {
                case let .success(summary):
                    self?.showToast("뷰어 열기: \(summary)")
                case let .failure(err):
                    self?.errorBanner = err.localizedDescription
                }
            }
        }
    }

    func launchExternalFromActivePreview(mode: FileViewerMode) {
        guard let payload = activeDiffPreview else { return }
        errorBanner = nil
        Task.detached(priority: .userInitiated) {
            let result = DiffViewerLauncher.launchExternal(
                mode: mode,
                repoRoot: payload.repoRoot,
                relativePath: payload.relativePath,
                baseRef: payload.baseRef,
                headRef: payload.headRef,
                isReferenceOnly: payload.isReferenceOnly,
                matchedLine: payload.firstMatchedLine
            )
            await MainActor.run { [weak self] in
                switch result {
                case let .success(summary):
                    self?.showToast("외부 뷰어 열기: \(summary)")
                case let .failure(err):
                    self?.errorBanner = err.localizedDescription
                }
            }
        }
    }

    func copyToClipboard(_ text: String, toast: String) {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(text, forType: .string)
        showToast(toast)
    }

    private func tick() async {
        now = Date()
        if unlockState.isUnlocked || !pending.isEmpty {
            let snap = await coordinator.snapshot()
            apply(snapshot: snap)
        }
    }

    private func apply(snapshot: QueueSnapshot) {
        self.pending = snapshot.pending
        self.recentHistory = snapshot.recentHistory
        self.unlockState = snapshot.unlockState
        self.onMenuBarStateChange?(snapshot.pending.count, snapshot.unlockState)
    }

    private func showToast(_ message: String) {
        toastMessage = message
        Task {
            try? await Task.sleep(nanoseconds: 2_800_000_000)
            if self.toastMessage == message {
                self.toastMessage = nil
            }
        }
    }

    private func describe(_ error: Error) -> String {
        if let localized = (error as? LocalizedError)?.errorDescription {
            return localized
        }
        if let unlockError = error as? UnlockSessionError {
            switch unlockError {
            case .alreadyAuthenticating:
                return "Touch ID 인증이 이미 진행 중입니다."
            case .cancelledDuringAuthentication:
                return "인증 도중 토글이 잠겨 요청을 안전하게 취소했습니다."
            case let .invalidDuration(seconds):
                return "허용되지 않는 시간입니다: \(Int(seconds))초 (최대 300초)"
            case let .authenticationFailed(reason):
                return "Touch ID 인증 실패: \(reason)"
            }
        }
        return error.localizedDescription
    }
}
