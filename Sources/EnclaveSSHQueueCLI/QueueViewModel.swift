// ---
// title: QueueViewModel
// description: SwiftUI 메뉴바 아웃박스·Touch ID 토글 UI와 ApprovalQueueCoordinator 액터 및 P4Merge 실행기를 연결하는 MainActor 브리지
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-24'
// ---
// [왜] 백그라운드 아웃박스·소켓 스냅샷을 1초 재렌더링 폭풍 없이 MainActor로 전달하고,
//   빠른 파일 클릭 시 P4Merge 실행 경쟁 조건과 Swift Concurrency 협력 풀 고갈을 막아야 한다.
// [동작] 동등성 가드가 있는 coordinator 옵저버, 전용 직렬/비협력 GCD 워커 큐와 세대 토큰(generation) 기반 P4Merge 실행,
//   및 Touch ID 토글/자동 잠금 제어를 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 실행 시 연속 파일 클릭·토글·대기열 갱신으로 검증한다.
// [한계] macOS AppKit(NSPasteboard)과 SwiftUI Combine 환경에서만 동작한다.

import AppKit
import Combine
import EnclaveSSHQueueCore
import Foundation

enum HistoryDeleteConfirmation: Equatable {
    case pruneOlderThan30Days
    case deleteAllCompleted

    var promptText: String {
        switch self {
        case .pruneOlderThan30Days:
            return "30일 이전 완료 기록을 영구 삭제합니다. 진행 중인 대기 요청은 유지됩니다."
        case .deleteAllCompleted:
            return "누적된 모든 완료 감사 기록을 영구 삭제합니다. 진행 중인 대기 요청은 유지됩니다."
        }
    }

    var confirmButtonTitle: String {
        switch self {
        case .pruneOlderThan30Days:
            return "30일 이전 삭제 실행"
        case .deleteAllCompleted:
            return "모든 기록 삭제 실행"
        }
    }
}

@MainActor
final class QueueViewModel: ObservableObject {
    @Published var pending: [PendingSignRequest] = []
    @Published var recentHistory: [AuditLogEntry] = []
    @Published var displayedDayHistory: [AuditLogEntry] = []
    @Published var allHistoryEntries: [AuditLogEntry] = []
    @Published var totalHistoryCount: Int = 0
    @Published var selectedHistoryDate: Date = Calendar.current.startOfDay(for: Date())
    @Published var pendingHistoryDeleteAction: HistoryDeleteConfirmation?
    @Published var isAllHistoryWindowOpen: Bool = false
    @Published var allHistorySearchQuery: String = ""
    @Published var allHistoryOutcomeFilter: AllHistoryOutcomeFilter = .all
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
    @Published var renamingKeyID: UUID?
    @Published var renameKeyDraft: String = ""
    @Published var errorBanner: String?
    @Published var toastMessage: String?
    @Published var isRefreshing: Bool = false
    @Published var loadingBlastFileKey: String?
    @Published var expandedImpactRequestIDs: Set<UUID> = []

    let socketPath: String
    let outboxPath: String
    let auditRetentionDays: Int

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
    private var externalLaunchGeneration: UInt64 = 0
    private var isExternalLaunchInFlight = false
    private var arrivalNotificationState = ArrivalNotificationState()

    private var onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)?
    private var onUnlockCompleted: (() -> Void)?
    private var onSurfaceError: (() -> Void)?
    private var onOpenAllHistoryWindow: (() -> Void)?
    private var isPopoverVisibleProvider: (() -> Bool)?
    private var onArrivalAlert: ((PendingArrivalAlert) -> Void)?

    init(
        coordinator: ApprovalQueueCoordinator,
        keyStore: SecureEnclaveKeyStore,
        socketPath: String,
        outboxPath: String,
        auditRetentionDays: Int = OutboxStore.defaultAuditRetentionDays,
        onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)? = nil,
        onUnlockCompleted: (() -> Void)? = nil,
        onSurfaceError: (() -> Void)? = nil,
        onOpenAllHistoryWindow: (() -> Void)? = nil,
        isPopoverVisibleProvider: (() -> Bool)? = nil,
        onArrivalAlert: ((PendingArrivalAlert) -> Void)? = nil
    ) {
        self.coordinator = coordinator
        self.keyStore = keyStore
        self.socketPath = socketPath
        self.outboxPath = outboxPath
        self.auditRetentionDays = max(0, auditRetentionDays)
        self.onMenuBarStateChange = onMenuBarStateChange
        self.onUnlockCompleted = onUnlockCompleted
        self.onSurfaceError = onSurfaceError
        self.onOpenAllHistoryWindow = onOpenAllHistoryWindow
        self.isPopoverVisibleProvider = isPopoverVisibleProvider
        self.onArrivalAlert = onArrivalAlert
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
        externalLaunchGeneration &+= 1
        loadingBlastFileKey = nil
        isExternalLaunchInFlight = false
        if let observerID {
            let coord = coordinator
            Task { await coord.removeObserver(observerID) }
        }
    }

    func handlePopoverClosed() {
        pendingHistoryDeleteAction = nil
        if QueueActionPolicy.shouldAutoLockOnPopoverClose(
            unlockState: unlockState,
            lockOnClose: lockOnClose,
            isInspectingInternalDiffWindow: false,
            isInspectingInternalHistoryWindow: isAllHistoryWindowOpen
        ) {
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

    func requestSplit(requestID: UUID, operatorNote: String? = nil) {
        errorBanner = nil
        if let blocked = QueueActionPolicy.evaluate(action: .requestSplit, unlockState: unlockState).blockedReason {
            errorBanner = blocked
            return
        }
        Task {
            let result = await coordinator.requestSplit(requestID: requestID, operatorNote: operatorNote)
            switch result {
            case .success:
                showToast("분할 요청 피드백을 호출 세션으로 전송했습니다.")
            case .failure(.requestNotFound):
                errorBanner = "이미 처리되었거나 클라이언트가 종료한 요청입니다."
            case .failure(.sessionLocked):
                errorBanner = QueueActionPolicy.toggleOffGuidance
            case let .failure(.signingFailed(detail)):
                errorBanner = "분할 요청 처리 실패: \(detail)"
            }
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
                    showToast("아웃박스 \(result.refreshedCount)건의 영향 범위·요청 사유를 새로고침했습니다.")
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
                showToast("최신 영향 범위·요청 사유를 새로고침했습니다.")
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

    func beginRenamingKey(_ key: ManagedKeyMetadata) {
        errorBanner = nil
        renamingKeyID = key.id
        renameKeyDraft = key.name
    }

    func cancelRenamingKey() {
        renamingKeyID = nil
        renameKeyDraft = ""
    }

    func commitRenamingKey(keyID: UUID) {
        errorBanner = nil
        let targetName = renameKeyDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targetName.isEmpty else { return }
        let previousName = keys.first(where: { $0.id == keyID })?.name ?? keyID.uuidString
        do {
            let updated = try keyStore.renameKey(nameOrID: keyID.uuidString, to: targetName)
            keys = keyStore.listKeys()
            renamingKeyID = nil
            renameKeyDraft = ""
            showToast("키 이름 변경 완료: '\(previousName)' → '\(updated.name)'")
        } catch {
            errorBanner = describe(error)
        }
    }

    var isSelectedHistoryDateToday: Bool {
        Calendar.current.isDateInToday(selectedHistoryDate)
    }

    var selectedHistoryDayLabel: String {
        let formattedDate = AuditLogCalendarWindow.formatLocalDay(selectedHistoryDate)
        return isSelectedHistoryDateToday ? "\(formattedDate) (오늘)" : formattedDate
    }

    var isHistoryDeleteEnabled: Bool {
        QueueActionPolicy.evaluate(action: .pruneHistory, unlockState: unlockState).isAllowed
    }

    func stepHistoryDay(by dayDelta: Int) {
        let calendar = Calendar.current
        let todayStart = calendar.startOfDay(for: Date())
        guard let candidateDay = calendar.date(byAdding: .day, value: dayDelta, to: selectedHistoryDate) else {
            return
        }
        let candidateStart = calendar.startOfDay(for: candidateDay)
        selectedHistoryDate = candidateStart > todayStart ? todayStart : candidateStart
        reloadSelectedHistoryDay()
    }

    func jumpHistoryToToday() {
        selectedHistoryDate = Calendar.current.startOfDay(for: Date())
        reloadSelectedHistoryDay()
    }

    func reloadSelectedHistoryDay() {
        let targetDate = selectedHistoryDate
        let coord = coordinator
        Task { [weak self] in
            let entries = await coord.historyEntries(forDay: targetDate)
            let snap = await coord.snapshot()
            await MainActor.run {
                guard let self else { return }
                self.totalHistoryCount = snap.totalHistoryCount
                if Calendar.current.isDate(self.selectedHistoryDate, inSameDayAs: targetDate) {
                    self.displayedDayHistory = entries
                }
            }
        }
    }

    func reloadAllHistoryEntries() {
        let coord = coordinator
        Task { [weak self] in
            let entries = await coord.allHistoryEntries()
            let snap = await coord.snapshot()
            await MainActor.run {
                guard let self else { return }
                self.allHistoryEntries = entries
                self.totalHistoryCount = snap.totalHistoryCount
            }
        }
    }

    func setOpenAllHistoryWindowHandler(_ handler: @escaping () -> Void) {
        self.onOpenAllHistoryWindow = handler
    }

    func openAllHistoryWindow() {
        guard QueueActionPolicy.evaluate(action: .viewAllHistory, unlockState: unlockState).isAllowed else {
            return
        }
        errorBanner = nil
        isAllHistoryWindowOpen = true
        reloadAllHistoryEntries()
        onOpenAllHistoryWindow?()
    }

    func handleAllHistoryWindowClosed() {
        isAllHistoryWindowOpen = false
        allHistoryEntries = []
        allHistorySearchQuery = ""
        allHistoryOutcomeFilter = .all
        pendingHistoryDeleteAction = nil
    }

    func requestHistoryDeleteConfirmation(_ action: HistoryDeleteConfirmation) {
        errorBanner = nil
        let policyAction: OutboxUserAction = action == .pruneOlderThan30Days ? .pruneHistory : .deleteAllHistory
        if let blocked = QueueActionPolicy.evaluate(action: policyAction, unlockState: unlockState).blockedReason {
            errorBanner = blocked
            return
        }
        pendingHistoryDeleteAction = action
    }

    func cancelHistoryDeleteConfirmation() {
        pendingHistoryDeleteAction = nil
    }

    func confirmPendingHistoryDelete() {
        guard let action = pendingHistoryDeleteAction else { return }
        pendingHistoryDeleteAction = nil
        errorBanner = nil
        let coord = coordinator
        Task { [weak self] in
            let result: Result<Int, ApprovalError>
            switch action {
            case .pruneOlderThan30Days:
                result = await coord.pruneCompletedHistory(olderThanDays: OutboxStore.manualPrunePresetDays)
            case .deleteAllCompleted:
                result = await coord.deleteAllCompletedHistory()
            }
            await MainActor.run {
                guard let self else { return }
                switch result {
                case let .success(deletedCount):
                    self.reloadSelectedHistoryDay()
                    if self.isAllHistoryWindowOpen {
                        self.reloadAllHistoryEntries()
                    }
                    if action == .pruneOlderThan30Days {
                        self.showToast("30일 이전 감사 기록 \(deletedCount)건을 삭제했습니다.")
                    } else {
                        self.showToast("완료된 감사 기록 \(deletedCount)건을 모두 삭제했습니다.")
                    }
                case .failure(.sessionLocked):
                    self.errorBanner = QueueActionPolicy.toggleOffGuidance
                case let .failure(.signingFailed(detail)):
                    self.errorBanner = "감사 기록 삭제 실패: \(detail)"
                case .failure(.requestNotFound):
                    self.errorBanner = "감사 기록 삭제 중 오류가 발생했습니다."
                }
            }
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

    /// Opens an immutable diff or 1-depth reference snapshot strictly in P4Merge (always permitted read-only even when Touch ID toggle is OFF).
    /// Runs blocking Git I/O on a dedicated non-cooperative GCD queue guarded by a monotonic generation token.
    func openBlastFile(
        report: BlastRadiusReport,
        relativePath: String,
        oldRelativePath: String? = nil,
        isReferenceOnly: Bool,
        matchedSymbols _: [String] = []
    ) {
        guard QueueActionPolicy.evaluate(action: .inspectDiff, unlockState: unlockState, isRefreshing: isRefreshing).isAllowed else {
            return
        }
        errorBanner = nil
        let fileKey = "\(isReferenceOnly ? "ref" : "mod")::\(relativePath)"

        guard !isExternalLaunchInFlight else { return }
        isExternalLaunchInFlight = true
        externalLaunchGeneration &+= 1
        let expectedExtGen = externalLaunchGeneration
        loadingBlastFileKey = fileKey

        let repoRoot = report.repoRoot
        let baseRef = report.baseRef
        let headRef = report.headRef
        diffWorkerQueue.async { [weak self] in
            let result = DiffViewerLauncher.launchExternal(
                mode: .p4merge,
                repoRoot: repoRoot,
                relativePath: relativePath,
                oldRelativePath: oldRelativePath,
                baseRef: baseRef,
                headRef: headRef,
                isReferenceOnly: isReferenceOnly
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

    func isImpactExpanded(for requestID: UUID) -> Bool {
        expandedImpactRequestIDs.contains(requestID)
    }

    func setImpactExpanded(_ isExpanded: Bool, for requestID: UUID) {
        if isExpanded {
            expandedImpactRequestIDs.insert(requestID)
        } else {
            expandedImpactRequestIDs.remove(requestID)
        }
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
        let previousPendingIDs = Set(self.pending.map(\.id))
        let changedMenuBar = (self.pending.count != snapshot.pending.count) || (self.unlockState != snapshot.unlockState)
        if self.pending != snapshot.pending {
            self.pending = snapshot.pending
            let activeIDs = Set(snapshot.pending.map(\.id))
            self.expandedImpactRequestIDs.formIntersection(activeIDs)
        }
        if let arrivalAlert = ArrivalNotificationPolicy.evaluate(
            previousPendingIDs: previousPendingIDs,
            currentPending: snapshot.pending,
            isPopoverVisible: isPopoverVisibleProvider?() ?? false,
            state: &arrivalNotificationState,
            now: Date()
        ) {
            onArrivalAlert?(arrivalAlert)
        }
        let historyChanged = self.recentHistory != snapshot.recentHistory
            || self.totalHistoryCount != snapshot.totalHistoryCount
        if self.recentHistory != snapshot.recentHistory {
            self.recentHistory = snapshot.recentHistory
        }
        if self.totalHistoryCount != snapshot.totalHistoryCount {
            self.totalHistoryCount = snapshot.totalHistoryCount
        }
        if isSelectedHistoryDateToday {
            if self.displayedDayHistory != snapshot.recentHistory {
                self.displayedDayHistory = snapshot.recentHistory
            }
        } else if historyChanged {
            reloadSelectedHistoryDay()
        }
        if isAllHistoryWindowOpen && historyChanged {
            reloadAllHistoryEntries()
        }
        if self.unlockState != snapshot.unlockState {
            self.unlockState = snapshot.unlockState
            if !snapshot.unlockState.isUnlocked {
                self.pendingHistoryDeleteAction = nil
            }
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
