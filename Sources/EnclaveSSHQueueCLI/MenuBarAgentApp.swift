// ---
// title: MenuBarAgentApp
// description: macOS NSStatusBar 메뉴바 아이콘·배지 카운터·NSPopover 및 SSH 에이전트 소켓 서버 수명주기 컨트롤러
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 별도 Xcode 프로젝트 없이 순수 SwiftPM 바이너리나 .app 번들에서 Dock 아이콘 없이 상주하며
//   메뉴바 배지로 대기 중인 서명 요청 수를 즉시 알리고 클릭 시 승인 팝오버를 열어야 한다.
// [동작] NSApplication(.accessory) 실행 시 SSHAgentSocketServer를 시작하고 NSStatusItem·NSPopover·SIGINT/SIGTERM 정리를 관리한다.
// [확인] swift build 컴파일 및 호스트 macOS에서 enclave-ssh-queue serve 기동으로 검증한다.
// [한계] macOS GUI 로그인 세션(WindowServer)이 연결된 환경에서만 serve GUI 모드가 동작한다.

import AppKit
import EnclaveSSHQueueCore
import Foundation
import SwiftUI

@MainActor
final class MenuBarAgentAppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private let keyStore: SecureEnclaveKeyStore
    private let socketURL: URL
    private let openOnStart: Bool

    private var coordinator: ApprovalQueueCoordinator?
    private var server: SSHAgentSocketServer?
    private var viewModel: QueueViewModel?
    private var statusItem: NSStatusItem?
    private var popover: NSPopover?
    private var signalSources: [DispatchSourceSignal] = []

    init(keyStore: SecureEnclaveKeyStore, socketURL: URL, openOnStart: Bool) {
        self.keyStore = keyStore
        self.socketURL = socketURL
        self.openOnStart = openOnStart
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let unlockSession = UnlockSessionManager(unlocker: MacOSBiometricUnlocker())
        let coordinator = ApprovalQueueCoordinator(signer: keyStore, unlockSession: unlockSession)
        let server = SSHAgentSocketServer(socketURL: socketURL, coordinator: coordinator)

        do {
            try server.start()
        } catch {
            fputs("오류: 소켓 서버 시작 실패: \(error.localizedDescription)\n", stderr)
            NSApplication.shared.terminate(nil)
            return
        }

        self.coordinator = coordinator
        self.server = server

        let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.statusItem = statusItem
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.toolTip = "enclave-ssh-queue — Secure Enclave 클릭 승인 대기열"
        }

        let vm = QueueViewModel(
            coordinator: coordinator,
            keyStore: keyStore,
            socketPath: socketURL.path
        ) { [weak self] pendingCount, unlockState in
            self?.updateStatusItem(pendingCount: pendingCount, unlockState: unlockState)
        }
        self.viewModel = vm

        let pop = NSPopover()
        pop.behavior = .transient
        pop.delegate = self
        pop.contentSize = NSSize(width: 440, height: 540)
        pop.contentViewController = NSHostingController(
            rootView: QueuePopoverView(viewModel: vm) { [weak self] in
                self?.gracefulQuit()
            }
        )
        self.popover = pop

        updateStatusItem(
            pendingCount: 0,
            unlockState: UnlockSessionState(isUnlocked: false, isAuthenticating: false, expiresAt: nil, remainingSeconds: 0)
        )
        installSignalHandlers()

        fputs("enclave-ssh-queue 실행 중 — SSH_AUTH_SOCK=\(socketURL.path)\n", stderr)

        if openOnStart {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.showPopover()
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        viewModel?.shutdown()
        if let coordinator {
            Task { await coordinator.lockNow() }
        }
        server?.stop()
    }

    func popoverDidClose(_ notification: Notification) {
        viewModel?.handlePopoverClosed()
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let popover else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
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
            let mm = unlockState.remainingSeconds / 60
            let ss = unlockState.remainingSeconds % 60
            let timerText = String(format: "%d:%02d", mm, ss)
            button.title = pendingCount > 0 ? " \(pendingCount) · \(timerText)" : " \(timerText)"
        } else {
            button.title = pendingCount > 0 ? " \(pendingCount)" : ""
        }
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
    static func run(keyStore: SecureEnclaveKeyStore, socketURL: URL, openOnStart: Bool) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = MenuBarAgentAppDelegate(
            keyStore: keyStore,
            socketURL: socketURL,
            openOnStart: openOnStart
        )
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
