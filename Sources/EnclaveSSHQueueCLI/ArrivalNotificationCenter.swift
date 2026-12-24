// ---
// title: ArrivalNotificationCenter
// description: macOS UserNotifications 기반 승인 대기 도착 배너 알림 어댑터 (.app 번들 안전 가드 포함)
// authors: [coralstay, ai-antigravity]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-24'
// updated_date: '2026-12-24'
// ---
// [왜] 메뉴바 팝오버가 닫혀 있을 때 새 승인 요청이 도착하면 macOS 시스템 알림 배너를 띄우고,
//   배너 클릭 시 곧바로 팝오버를 열어 수 시간 대기 방치를 방지한다.
// [동작] .app 번들 실행 여부를 확인한 뒤에만 UNUserNotificationCenter 권한을 요청하고 배너를 발송한다.
//   일반 CLI 바이너리나 권한 거부 상태에서는 예외 없이 조용히 메뉴바 배지 모드로 폴백한다.
// [확인] swift build 컴파일과 호스트 macOS .app 실행 시 대기 요청 도착 배너 표시로 확인한다.
// [한계] macOS 시스템 설정에서 알림이 차단되어 있으면 배너가 표시되지 않으며 메뉴바 숫자 배지로 대체된다.

import EnclaveSSHQueueCore
import Foundation
import UserNotifications

@MainActor
final class ArrivalNotificationCenter: NSObject, UNUserNotificationCenterDelegate {
    private let onNotificationTapped: () -> Void
    private let isPopoverVisible: () -> Bool
    private var isAuthorizedOrRequested = false

    private static var isRunningInsideAppBundle: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    init(
        isPopoverVisible: @escaping () -> Bool,
        onNotificationTapped: @escaping () -> Void
    ) {
        self.isPopoverVisible = isPopoverVisible
        self.onNotificationTapped = onNotificationTapped
        super.init()
    }

    func start() {
        guard Self.isRunningInsideAppBundle else { return }
        let notificationCenter = UNUserNotificationCenter.current()
        notificationCenter.delegate = self
        guard !isAuthorizedOrRequested else { return }
        isAuthorizedOrRequested = true
        notificationCenter.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func deliver(_ alert: PendingArrivalAlert) {
        guard Self.isRunningInsideAppBundle else { return }
        let content = UNMutableNotificationContent()
        content.title = alert.title
        content.subtitle = alert.subtitle
        content.body = alert.body
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: alert.identifier,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { _ in }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        let popoverIsShown = await MainActor.run {
            self.isPopoverVisible()
        }
        return popoverIsShown ? [] : [.banner, .sound]
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        await MainActor.run {
            self.onNotificationTapped()
        }
    }
}
