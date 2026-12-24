// ---
// title: MenuBarAgentApp
// description: macOS 메뉴바 아이콘·토글 상태 배지·NSPopover 자동 복원·화면 잠금 자동 OFF 및 소켓 서버 수명주기 컨트롤러
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-24'
// ---
// [왜] Dock 아이콘 없이 상주하면서 대기열 요청 수와 Touch ID 토글 ON/OFF 상태를 메뉴바에 표시하고,
//   Touch ID 창 종료 직후 팝오버 자동 복원과 macOS 화면 잠금·잠자기 시 토글 자동 OFF를 보장해야 한다.
// [동작] OutboxStore(SQLite WAL)·ApprovalQueueCoordinator·SSHAgentSocketServer를 조립하고
//   DistributedNotificationCenter(screenIsLocked)와 NSWorkspace 잠자기 알림을 구독한다.
// [확인] swift build 컴파일 및 호스트 macOS에서 enclave-ssh-queue serve 기동으로 검증한다.
// [한계] macOS GUI 로그인 세션(WindowServer)이 연결된 환경에서만 serve GUI 모드가 동작한다.

import AppKit
import EnclaveSSHQueueCore
import Foundation
import SwiftUI

@MainActor
final class MenuBarAgentAppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private static let auditRetentionSweepIntervalSeconds: Int = 86_400

    private let keyStore: SecureEnclaveKeyStore
    private let socketURL: URL
    private let openOnStart: Bool
    private let auditRetentionDays: Int

    private var outboxStore: OutboxStore?
    private var coordinator: ApprovalQueueCoordinator?
    private var server: SSHAgentSocketServer?
    private var gateServer: PreConnectGateServer?
    private var viewModel: QueueViewModel?
    private var allHistoryWindowController: AllHistoryWindowController?
    private var arrivalNotificationCenter: ArrivalNotificationCenter?
    private var statusItem: NSStatusItem?
    private var popover: NSPopover?
    private var retentionSweepTimer: DispatchSourceTimer?
    private var signalSources: [DispatchSourceSignal] = []
    private var distributedObservers: [NSObjectProtocol] = []
    private var workspaceObservers: [NSObjectProtocol] = []

    init(
        keyStore: SecureEnclaveKeyStore,
        socketURL: URL,
        openOnStart: Bool,
        auditRetentionDays: Int = OutboxStore.defaultAuditRetentionDays
    ) {
        self.keyStore = keyStore
        self.socketURL = socketURL
        self.openOnStart = openOnStart
        self.auditRetentionDays = max(0, auditRetentionDays)
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let dbURL = OutboxStore.defaultDatabaseURL(baseDirectory: keyStore.baseDirectory)
        let store: OutboxStore?
        do {
            store = try OutboxStore(databasePath: dbURL.path)
        } catch {
            fputs("경고: 아웃박스 SQLite 초기화 실패(메모리 모드로 계속): \(error.localizedDescription)\n", stderr)
            store = nil
        }
        self.outboxStore = store

        let unlockSession = UnlockSessionManager(unlocker: MacOSBiometricUnlocker())
        let coordinator = ApprovalQueueCoordinator(
            signer: keyStore,
            unlockSession: unlockSession,
            outboxStore: store,
            auditRetentionDays: auditRetentionDays
        )
        let keyStoreRef = keyStore
        let server = SSHAgentSocketServer(
            socketURL: socketURL,
            coordinator: coordinator,
            identitiesProvider: { keyStoreRef.listIdentities() }
        )
        let gateSocketURL = PreConnectGateServer.siblingGateSocketURL(forAgentSocketURL: socketURL)
        let gateServer = PreConnectGateServer(
            socketURL: gateSocketURL,
            coordinator: coordinator
        )

        do {
            try server.start()
        } catch {
            fputs("오류: 소켓 서버 시작 실패: \(error.localizedDescription)\n", stderr)
            NSApplication.shared.terminate(nil)
            return
        }
        do {
            try gateServer.start()
        } catch {
            fputs("경고: 연결 전 게이트 소켓(gate.sock) 시작 실패(일반 에이전트 모드로 계속): \(error.localizedDescription)\n", stderr)
        }

        self.coordinator = coordinator
        self.server = server
        self.gateServer = gateServer

        let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.statusItem = statusItem
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.toolTip = "enclave-ssh-queue — Secure Enclave 아웃박스 · Touch ID 토글 승인"
        }

        installMainMenu()
        DiffViewerLauncher.cleanupStaleSnapshots()

        let historyWindowController = AllHistoryWindowController()
        self.allHistoryWindowController = historyWindowController

        let notificationCenter = ArrivalNotificationCenter(
            isPopoverVisible: { [weak self] in
                self?.popover?.isShown ?? false
            },
            onNotificationTapped: { [weak self] in
                self?.viewModel?.selectedTab = .queue
                self?.ensurePopoverShown()
            }
        )
        notificationCenter.start()
        self.arrivalNotificationCenter = notificationCenter

        let vm = QueueViewModel(
            coordinator: coordinator,
            keyStore: keyStore,
            socketPath: socketURL.path,
            outboxPath: dbURL.path,
            auditRetentionDays: auditRetentionDays,
            onMenuBarStateChange: { [weak self] pendingCount, unlockState in
                self?.updateStatusItem(pendingCount: pendingCount, unlockState: unlockState)
            },
            onUnlockCompleted: { [weak self] in
                // Re-open popover automatically if macOS Touch ID sheet dismissed the transient popover.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self] in
                    self?.ensurePopoverShown()
                }
            },
            onSurfaceError: { [weak self] in
                self?.ensurePopoverShown()
            },
            isPopoverVisibleProvider: { [weak self] in
                self?.popover?.isShown ?? false
            },
            onArrivalAlert: { [weak self] alert in
                self?.arrivalNotificationCenter?.deliver(alert)
            }
        )
        let openAllHistoryHandler: () -> Void = { [weak self, weak vm] in
            guard let self, let vm else { return }
            self.allHistoryWindowController?.show(viewModel: vm)
        }
        vm.setOpenAllHistoryWindowHandler(openAllHistoryHandler)
        self.viewModel = vm

        let pop = NSPopover()
        pop.behavior = .transient
        pop.delegate = self
        pop.contentSize = NSSize(width: 540, height: 640)
        pop.contentViewController = NSHostingController(
            rootView: QueuePopoverView(viewModel: vm) { [weak self] in
                self?.gracefulQuit()
            }
        )
        self.popover = pop

        updateStatusItem(
            pendingCount: 0,
            unlockState: UnlockSessionState(isUnlocked: false, isAuthenticating: false)
        )
        installSignalHandlers()
        installScreenLockObservers()
        installPeriodicAuditRetentionTimer(coordinator: coordinator)

        fputs("enclave-ssh-queue 실행 중 — SSH_AUTH_SOCK=\(socketURL.path)\n", stderr)

        if openOnStart {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.showPopover()
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        for obs in distributedObservers {
            DistributedNotificationCenter.default().removeObserver(obs)
        }
        distributedObservers.removeAll()
        for obs in workspaceObservers {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
        workspaceObservers.removeAll()

        retentionSweepTimer?.cancel()
        retentionSweepTimer = nil
        allHistoryWindowController?.close()
        allHistoryWindowController = nil

        viewModel?.shutdown()
        if let coordinator {
            Task { await coordinator.lockNow() }
        }
        gateServer?.stop()
        server?.stop()
    }

    func popoverDidClose(_ notification: Notification) {
        viewModel?.handlePopoverClosed()
    }

    private func installMainMenu() {
        // Accessory apps without a storyboard lack NSApp.mainMenu, which breaks Cmd+C/V/X/A/W.
        let mainMenu = NSMenu()
        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "종료", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        let editMenuItem = NSMenuItem(title: "편집", action: nil, keyEquivalent: "")
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "편집")
        editMenu.addItem(withTitle: "오려두기", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "복사", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "붙여넣기", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "모두 선택", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        let windowMenuItem = NSMenuItem(title: "윈도우", action: nil, keyEquivalent: "")
        mainMenu.addItem(windowMenuItem)
        let windowMenu = NSMenu(title: "윈도우")
        windowMenu.addItem(withTitle: "닫기", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenuItem.submenu = windowMenu

        NSApplication.shared.mainMenu = mainMenu
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let popover else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            viewModel?.reloadKeys()
            viewModel?.reloadSelectedHistoryDay()
            viewModel?.refreshAll(silent: true)
            showPopover()
        }
    }

    private func ensurePopoverShown() {
        guard let popover else { return }
        if !popover.isShown {
            showPopover()
        }
    }

    private func showPopover() {
        guard let popover, let button = statusItem?.button else { return }
        NSApplication.shared.activate(ignoringOtherApps: true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
    }

    private func updateStatusItem(pendingCount: Int, unlockState: UnlockSessionState) {
        guard let button = statusItem?.button else { return }
        let symbolName = unlockState.isUnlocked ? "lock.open.fill" : "key.fill"
        button.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: "enclave-ssh-queue")
        button.imagePosition = .imageLeading

        if unlockState.isUnlocked {
            if unlockState.isToggleMode {
                button.title = pendingCount > 0 ? " ON · \(pendingCount)" : " ON"
            } else {
                let mm = unlockState.remainingSeconds / 60
                let ss = unlockState.remainingSeconds % 60
                let timerText = String(format: "%d:%02d", mm, ss)
                button.title = pendingCount > 0 ? " \(pendingCount) · \(timerText)" : " \(timerText)"
            }
        } else {
            button.title = pendingCount > 0 ? " \(pendingCount)" : ""
        }
    }

    private func installScreenLockObservers() {
        let distCenter = DistributedNotificationCenter.default()
        for name in [
            NSNotification.Name("com.apple.screenIsLocked"),
            NSNotification.Name("com.apple.screensaver.didstart")
        ] {
            let obs = distCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.viewModel?.handleScreenLockedOrSlept()
                }
            }
            distributedObservers.append(obs)
        }

        let wsCenter = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.willSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification
        ] {
            let obs = wsCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.viewModel?.handleScreenLockedOrSlept()
                }
            }
            workspaceObservers.append(obs)
        }
    }

    private func installPeriodicAuditRetentionTimer(coordinator: ApprovalQueueCoordinator) {
        guard auditRetentionDays > 0 else { return }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(
            deadline: .now() + .seconds(Self.auditRetentionSweepIntervalSeconds),
            repeating: .seconds(Self.auditRetentionSweepIntervalSeconds),
            leeway: .seconds(300)
        )
        timer.setEventHandler {
            Task {
                _ = await coordinator.runPeriodicAuditRetentionSweep()
            }
        }
        timer.resume()
        retentionSweepTimer = timer
    }

    private func installSignalHandlers() {
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            source.setEventHandler { [weak self] in
                self?.gracefulQuit()
            }
            source.resume()
            signalSources.append(source)
        }
    }

    private func gracefulQuit() {
        NSApplication.shared.terminate(nil)
    }
}

@MainActor
enum MenuBarAgentRunner {
    static func run(
        keyStore: SecureEnclaveKeyStore,
        socketURL: URL,
        openOnStart: Bool,
        auditRetentionDays: Int = OutboxStore.defaultAuditRetentionDays
    ) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = MenuBarAgentAppDelegate(
            keyStore: keyStore,
            socketURL: socketURL,
            openOnStart: openOnStart,
            auditRetentionDays: auditRetentionDays
        )
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
