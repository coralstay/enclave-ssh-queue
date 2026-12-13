// ---
// title: QueueViewModel
// description: SwiftUI 메뉴바 대기열 UI와 ApprovalQueueCoordinator 액터를 연결하는 MainActor 상태 브리지
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 백그라운드 소켓 스레드에서 들어오는 대기열 스냅샷과 1초 카운트다운 타이머를 안전하게 MainActor로 전달해
//   메뉴바 배지와 팝오버 버튼 상태를 즉시 동기화해야 한다.
// [동작] coordinator 옵저버를 등록하고 잠금 해제·즉시 잠금·개별/일괄 승인·거절·키 생성·클립보드 복사 액션을 제공한다.
// [확인] swift build 컴파일 및 macOS 메뉴바 실행 시 대기열 갱신·카운트다운 자동 잠금으로 검증한다.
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
        expiresAt: nil,
        remainingSeconds: 0
    )
    @Published var selectedDurationSeconds: TimeInterval = 180
    @Published var lockOnClose: Bool = false
    @Published var selectedTab: PopoverTab = .queue
    @Published var newKeyName: String = ""
    @Published var newKeyRequiresBiometry: Bool = true
    @Published var errorBanner: String?
    @Published var toastMessage: String?
    @Published var now = Date()

    let socketPath: String
    private let coordinator: ApprovalQueueCoordinator
    private let keyStore: SecureEnclaveKeyStore
    private var observerID: UUID?
    private var ticker: Timer?
    private var onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)?

    init(
        coordinator: ApprovalQueueCoordinator,
        keyStore: SecureEnclaveKeyStore,
        socketPath: String,
        onMenuBarStateChange: ((Int, UnlockSessionState) -> Void)? = nil
    ) {
        self.coordinator = coordinator
        self.keyStore = keyStore
        self.socketPath = socketPath
        self.onMenuBarStateChange = onMenuBarStateChange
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
        if lockOnClose && unlockState.isUnlocked {
            lockNow()
        }
    }

    func unlockWithTouchID() {
        errorBanner = nil
        let duration = selectedDurationSeconds
        Task {
            do {
                _ = try await coordinator.unlock(duration: duration)
                showToast("Touch ID 잠금 해제 완료 (\(Int(duration / 60))분)")
            } catch {
                errorBanner = describe(error)
            }
        }
    }

    func lockNow() {
        Task {
            await coordinator.lockNow()
            showToast("승인 세션을 즉시 잠갔습니다.")
        }
    }

    func approve(requestID: UUID) {
        errorBanner = nil
        Task {
            let result = await coordinator.approve(requestID: requestID)
            switch result {
            case .success:
                showToast("서명 요청을 승인했습니다.")
            case .failure(.sessionLocked):
                errorBanner = "승인 세션이 잠겨 있습니다. 먼저 'Touch ID로 잠금 해제'를 눌러 주세요."
            case let .failure(.signingFailed(detail)):
                errorBanner = "서명 실패: \(detail)"
            case .failure(.requestNotFound):
                errorBanner = "이미 처리되었거나 클라이언트가 종료한 요청입니다."
            }
        }
    }

    func reject(requestID: UUID) {
        errorBanner = nil
        Task {
            await coordinator.reject(requestID: requestID)
            showToast("서명 요청을 거절했습니다.")
        }
    }

    func approveAll() {
        errorBanner = nil
        Task {
            let result = await coordinator.approveAll()
            if result.locked {
                errorBanner = "잠금 해제 세션이 없거나 만료되었습니다. 다시 Touch ID로 잠금 해제하세요."
            } else if result.failed > 0 {
                errorBanner = "승인 \(result.approved)건, 실패 \(result.failed)건"
            } else if result.approved > 0 {
                showToast("대기열 \(result.approved)건을 모두 승인했습니다.")
            }
        }
    }

    func rejectAll() {
        errorBanner = nil
        Task {
            await coordinator.rejectAll()
            showToast("대기 중인 요청을 모두 거절했습니다.")
        }
    }

    func createKey(name: String, requiresBiometry: Bool) {
        errorBanner = nil
        do {
            let created = try keyStore.createKey(name: name, requiresBiometry: requiresBiometry)
            keys = keyStore.listKeys()
            copyToClipboard(created.publicKeyOpenSSH, toast: "키 '\(created.name)' 생성 및 공개키 복사 완료")
        } catch {
            errorBanner = describe(error)
        }
    }

    func reloadKeys() {
        errorBanner = nil
        do {
            try keyStore.reload()
            keys = keyStore.listKeys()
        } catch {
            errorBanner = describe(error)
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
            try? await Task.sleep(nanoseconds: 2_500_000_000)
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
            case let .invalidDuration(seconds):
                return "허용되지 않는 잠금 해제 시간입니다: \(Int(seconds))초 (최대 300초)"
            case let .authenticationFailed(reason):
                return "Touch ID 인증 실패: \(reason)"
            }
        }
        return error.localizedDescription
    }
}
