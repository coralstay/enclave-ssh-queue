// ---
// title: QueueViewModel
// description: SwiftUI 메뉴바 아웃박스·Touch ID 토글 UI와 ApprovalQueueCoordinator 액터 및 부동 Diff 검사기를 연결하는 MainActor 브리지
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-18'
// ---
// [왜] 백그라운드 아웃박스·소켓 스냅샷을 1초 재렌더링 폭풍 없이 MainActor로 전달하고,
//   빠른 파일 클릭 시 Diff 로드 경쟁 조건과 Swift Concurrency 협력 풀 고갈을 막아야 한다.
// [동작] 동등성 가드가 있는 coordinator 옵저버, 전용 직렬/비협력 GCD 워커 큐와 세대 토큰(generation) 기반 Diff 요청 취소,
//   독립 DiffInspectorState 브리지 및 Touch ID 토글/자동 잠금 제어를 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 실행 시 연속 파일 클릭·토글·대기열 갱신으로 검증한다.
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
    @Published var loadingBlastFileKey: String?
    @Published var viewerMode: FileViewerMode = {
        let saved = UserDefaults.standard.string(forKey: "enclave_ssh_queue.file_viewer_mode")
        return saved.flatMap(FileViewerMode.init(rawValue:)) ?? .builtinDiff
    }() {
        didSet {
            UserDefaults.standard.set(viewerMode.rawValue, forKey: "enclave_ssh_queue.file_viewer_mode")
        }
    }

    let diffInspectorState = DiffInspectorState()
    let socketPath: String
    let outboxPath: String

    private let coordinator: ApprovalQueueCoordinator
    private let keyStore: SecureEnclaveKeyStore
    private let diffWorkerQueue = DispatchQueue(
        label: "com.coralstay.enclave-ssh-queue.diff-worker",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private var observerID: UUID?
    private var timedCountdownTicker: Timer?
    private var toastDismissTask: Task<Void, Never>?
    private var diffRequestGeneration: UInt64 = 0
    private var externalLaunchGeneration: UInt64 = 0
    private var isExternalLaunchInFlight = false

    private var onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)?
    private var onUnlockCompleted: (() -> Void)?
    private var onPresentDiffInspector: (() -> Void)?
    private var onSurfaceError: (() -> Void)?
    private var isDiffInspectorVisibleProvider: (() -> Bool)?

    init(
        coordinator: ApprovalQueueCoordinator,
        keyStore: SecureEnclaveKeyStore,
        socketPath: String,
        outboxPath: String,
        onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)? = nil,
        onUnlockCompleted: (() -> Void)? = nil,
        onPresentDiffInspector: (() -> Void)? = nil,
        onSurfaceError: (() -> Void)? = nil,
        isDiffInspectorVisibleProvider: (() -> Bool)? = nil
    ) {
        self.coordinator = coordinator
        self.keyStore = keyStore
        self.socketPath = socketPath
        self.outboxPath = outboxPath
        self.onMenuBarStateChange = onMenuBarStateChange
        self.onUnlockCompleted = onUnlockCompleted
        self.onPresentDiffInspector = onPresentDiffInspector
        self.onSurfaceError = onSurfaceError
        self.isDiffInspectorVisibleProvider = isDiffInspectorVisibleProvider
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

        // Only poll snapshot periodically for legacy timed-unlock countdown expiry; never trigger idle 1 Hz SwiftUI redraws.
        self.timedCountdownTicker = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.tickTimedSessionIfNeeded()
            }
        }
    }

    func shutdown() {
        timedCountdownTicker?.invalidate()
        timedCountdownTicker = nil
        toastDismissTask?.cancel()
        toastDismissTask = nil
        diffRequestGeneration &+= 1
        externalLaunchGeneration &+= 1
        loadingBlastFileKey = nil
        isExternalLaunchInFlight = false
        diffInspectorState.reset()
        if let observerID {
            let coord = coordinator
            Task { await coord.removeObserver(observerID) }
        }
    }

    func handlePopoverClosed() {
        let inspectingDiff = isDiffInspectorVisibleProvider?() ?? false
        if QueueActionPolicy.shouldAutoLockOnPopoverClose(
            unlockState: unlockState,
            lockOnClose: lockOnClose,
            isInspectingInternalDiffWindow: inspectingDiff
        ) {
            disableToggle(reasonToast: "창이 닫혀 승인 토글을 OFF로 전환했습니다.")
        }
    }

    func closeDiffInspector() {
        diffRequestGeneration &+= 1
        loadingBlastFileKey = nil
        diffInspectorState.reset()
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

    /// Read-only refresh (allowed even while Touch ID toggle is OFF).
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

    /// Opens an immutable diff or 1-depth reference preview (always permitted read-only even when Touch ID toggle is OFF).
    /// Runs blocking Git I/O on a dedicated non-cooperative GCD queue guarded by a monotonic generation token.
    func openBlastFile(
        report: BlastRadiusReport,
        relativePath: String,
        oldRelativePath: String? = nil,
        isReferenceOnly: Bool,
        matchedSymbols: [String] = [],
        overrideMode: FileViewerMode? = nil
    ) {
        guard QueueActionPolicy.evaluate(action: .inspectDiff, unlockState: unlockState, isRefreshing: isRefreshing).isAllowed else {
            return
        }
        let mode = overrideMode ?? viewerMode
        errorBanner = nil
        let fileKey = "\(isReferenceOnly ? "ref" : "mod")::\(relativePath)"

        if mode == .builtinDiff {
            diffRequestGeneration &+= 1
            let expectedGen = diffRequestGeneration
            loadingBlastFileKey = fileKey
            diffInspectorState.showLoading(relativePath: relativePath, isReferenceOnly: isReferenceOnly)
            onPresentDiffInspector?()

            let repoRoot = report.repoRoot
            let baseRef = report.baseRef
            let headRef = report.headRef
            diffWorkerQueue.async { [weak self] in
                let preview = DiffViewerLauncher.buildPreview(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    oldRelativePath: oldRelativePath,
                    baseRef: baseRef,
                    headRef: headRef,
                    isReferenceOnly: isReferenceOnly,
                    matchedSymbols: matchedSymbols
                )
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.diffRequestGeneration == expectedGen else { return }
                    self.loadingBlastFileKey = nil
                    self.diffInspectorState.showLoaded(preview)
                }
            }
            return
        }

        guard !isExternalLaunchInFlight else { return }
        isExternalLaunchInFlight = true
        externalLaunchGeneration &+= 1
        let expectedExtGen = externalLaunchGeneration
        loadingBlastFileKey = fileKey

        let repoRoot = report.repoRoot
        let baseRef = report.baseRef
        let headRef = report.headRef
        diffWorkerQueue.async { [weak self] in
            var matchedLine: Int?
            if isReferenceOnly && !matchedSymbols.isEmpty {
                matchedLine = DiffViewerLauncher.firstMatchedLine(
                    repoRoot: repoRoot,
                    relativePath: relativePath,
                    headRef: headRef,
                    matchedSymbols: matchedSymbols
                )
            }
            let result = DiffViewerLauncher.launchExternal(
                mode: mode,
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly,
                matchedLine: matchedLine
            )
            DispatchQueue.main.async { [weak self] in
                guard let self, self.externalLaunchGeneration == expectedExtGen else { return }
                self.isExternalLaunchInFlight = false
                self.loadingBlastFileKey = nil
                switch result {
                case let .success(summary):
                    self.showToast("뷰어 열기: \(summary)")
                case let .failure(err):
                    self.errorBanner = err.localizedDescription
                    self.onSurfaceError?()
                }
            }
        }
    }

    func launchExternalFromActivePreview(mode: FileViewerMode) {
        guard let payload = diffInspectorState.activePayload else { return }
        guard !isExternalLaunchInFlight else { return }
        isExternalLaunchInFlight = true
        diffInspectorState.errorBanner = nil
        diffInspectorState.launchingMode = mode
        externalLaunchGeneration &+= 1
        let expectedExtGen = externalLaunchGeneration

        diffWorkerQueue.async { [weak self] in
            let result = DiffViewerLauncher.launchExternal(
                mode: mode,
                repoRoot: payload.repoRoot,
                relativePath: payload.relativePath,
                oldRelativePath: payload.oldRelativePath,
                baseRef: payload.baseRef,
                headRef: payload.headRef,
                isReferenceOnly: payload.isReferenceOnly,
                matchedLine: payload.firstMatchedLine
            )
            DispatchQueue.main.async { [weak self] in
                guard let self, self.externalLaunchGeneration == expectedExtGen else { return }
                self.isExternalLaunchInFlight = false
                self.diffInspectorState.launchingMode = nil
                switch result {
                case let .success(summary):
                    self.diffInspectorState.showToast("외부 뷰어 열기: \(summary)")
                case let .failure(err):
                    self.diffInspectorState.errorBanner = err.localizedDescription
                }
            }
        }
    }

    func copyActivePreviewPath() {
        guard let payload = diffInspectorState.activePayload else { return }
        let abs = URL(fileURLWithPath: payload.repoRoot)
            .appendingPathComponent(payload.relativePath)
            .path
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(abs, forType: .string)
        diffInspectorState.showToast("파일 경로를 복사했습니다.")
    }

    func copyActivePreviewDiff() {
        guard let payload = diffInspectorState.activePayload, !payload.diffText.isEmpty else { return }
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(payload.diffText, forType: .string)
        diffInspectorState.showToast("Diff 텍스트를 복사했습니다.")
    }

    func copyToClipboard(_ text: String, toast: String) {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(text, forType: .string)
        showToast(toast)
    }

    private func tickTimedSessionIfNeeded() async {
        // Only poll coordinator when a timed (non-toggle) unlock is active so countdown expiry refreshes cleanly.
        if unlockState.isUnlocked && !unlockState.isToggleMode {
            let snap = await coordinator.snapshot()
            apply(snapshot: snap)
        }
    }

    private func apply(snapshot: QueueSnapshot) {
        let changedMenuBar = (self.pending.count != snapshot.pending.count) || (self.unlockState != snapshot.unlockState)
        if self.pending != snapshot.pending {
            self.pending = snapshot.pending
        }
        if self.recentHistory != snapshot.recentHistory {
            self.recentHistory = snapshot.recentHistory
        }
        if self.unlockState != snapshot.unlockState {
            self.unlockState = snapshot.unlockState
        }
        if changedMenuBar {
            self.onMenuBarStateChange?(snapshot.pending.count, snapshot.unlockState)
        }
    }

    private func showToast(_ message: String) {
        toastDismissTask?.cancel()
        toastMessage = message
        toastDismissTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_800_000_000)
            guard !Task.isCancelled else { return }
            if self?.toastMessage == message {
                self?.toastMessage = nil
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
