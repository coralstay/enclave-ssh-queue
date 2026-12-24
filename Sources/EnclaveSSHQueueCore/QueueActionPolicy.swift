// ---
// title: QueueActionPolicy
// description: 아웃박스 승인·거절·리프레시 버튼 활성/차단 규칙 및 자리 비움·창 닫힘 자동 잠금 순수 정책 모듈
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-24'
// ---
// [왜] Touch ID 승인 토글이 OFF일 때 승인·거절을 모두 차단하고 읽기 전용 리프레시만 허용하며,
//   Touch ID 인증 시트 도중 창이 닫혀도 토글이 잠기지 않고 화면 잠금 시 즉시 잠기는 불변식을 AppKit 없이 단위 테스트해야 한다.
// [동작] QueueViewModel과 QueuePopoverView의 버튼 활성·차단·안내 문구·자동 잠금 판정을 순수 함수(QueueActionPolicy)로 집중한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/QueuePolicyBlastAndStressTests.swift에서 전 상태 조합을 결정론적으로 검증한다.
// [한계] SwiftUI 렌더링 픽셀 배치나 macOS LocalAuthentication 하드웨어 시트 동작은 다루지 않으며 상태 전이 규칙에 한정한다.

import Foundation

public enum OutboxUserAction: Equatable, Sendable, CaseIterable {
    case approve
    case reject
    case requestSplit
    case approveAll
    case rejectAll
    case pruneHistory
    case deleteAllHistory
    case refresh
    case inspectDiff
    case viewAllHistory
}

public enum ActionGateVerdict: Equatable, Sendable {
    case allowed
    case blocked(reason: String)

    public var isAllowed: Bool {
        if case .allowed = self { return true }
        return false
    }

    public var blockedReason: String? {
        if case let .blocked(reason) = self { return reason }
        return nil
    }
}

public enum QueueActionPolicy {
    public static let toggleOffGuidance =
        "Touch ID 승인 토글이 OFF 상태입니다. 승인·거절하려면 먼저 상단 'Touch ID로 켜기'로 토글을 켜 주세요."

    public static let authenticatingGuidance =
        "Touch ID 인증이 진행 중입니다. 완료될 때까지 잠시 기다려 주세요."

    public static let refreshingGuidance =
        "아웃박스 새로고침이 이미 진행 중입니다."

    /// Evaluates whether a given outbox action is permitted under the current unlock and refresh state.
    /// Strict Fail-Closed: when Touch ID toggle is OFF (or authenticating), ALL approve/reject actions are blocked;
    /// read-only `.refresh` remains permitted whenever not already refreshing.
    public static func evaluate(
        action: OutboxUserAction,
        unlockState: UnlockSessionState,
        isRefreshing: Bool = false
    ) -> ActionGateVerdict {
        switch action {
        case .inspectDiff, .viewAllHistory:
            // Read-only immutable Diff/file and full audit log inspection are ALWAYS allowed even while Touch ID toggle is OFF or refreshing.
            return .allowed

        case .refresh:
            return isRefreshing ? .blocked(reason: refreshingGuidance) : .allowed

        case .approve, .reject, .requestSplit, .approveAll, .rejectAll, .pruneHistory, .deleteAllHistory:
            if unlockState.isAuthenticating {
                return .blocked(reason: authenticatingGuidance)
            }
            if !unlockState.isUnlocked {
                return .blocked(reason: toggleOffGuidance)
            }
            return .allowed
        }
    }

    /// Determines whether closing the menu bar popover should lock the Touch ID toggle.
    /// Never locks while the macOS Touch ID sheet is actively stealing focus (`isAuthenticating == true`)
    /// or while focus moves to the app's own Diff/History inspector window.
    public static func shouldAutoLockOnPopoverClose(
        unlockState: UnlockSessionState,
        lockOnClose: Bool,
        isInspectingInternalDiffWindow: Bool = false,
        isInspectingInternalHistoryWindow: Bool = false
    ) -> Bool {
        guard !unlockState.isAuthenticating,
              !isInspectingInternalDiffWindow,
              !isInspectingInternalHistoryWindow
        else { return false }
        return lockOnClose && unlockState.isUnlocked
    }

    /// Determines whether macOS screen lock / screensaver / sleep / user-switch should lock the toggle.
    /// Locks both active unlocked sessions and in-flight authentication attempts (Fail-Closed).
    public static func shouldAutoLockOnScreenEvent(
        unlockState: UnlockSessionState,
        lockOnScreenLock: Bool
    ) -> Bool {
        lockOnScreenLock && (unlockState.isUnlocked || unlockState.isAuthenticating)
    }
}
