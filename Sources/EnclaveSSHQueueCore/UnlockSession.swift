// ---
// title: UnlockSession
// description: Touch ID 1회 승인 토글(OFF->ON 무기한 유지 · 수동 OFF · 화면 잠금 자동 OFF) 및 세대 번호 재진입 차단 상태 머신
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-17'
// ---
// [왜] 동시 다중 Touch ID 교착을 차단하고, 5분 타이머 반복 인증 대신 사용자가 Touch ID 1회로 승인 토글을 ON으로 켠 뒤
//   직접 OFF로 끄거나 화면이 잠길 때까지 유지하며, 액터 재진입으로 잠근 세션이 되살아나는 경쟁 조건을 막아야 한다.
// [동작] BiometricUnlocker를 단일 실행(Single-Flight)으로 호출하고 단조 generation 번호로 lockNow() 경쟁을 차단한다.
//   토글 모드(duration == nil)는 만료 없이 유지되며, 구형 타이머 키용 유한 시간 모드(<=300초)도 호환 지원한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 토글 ON/OFF, 동시 인증 차단, 인증 중 lockNow() 재진입 무효화를 검증한다.
// [한계] Apple hardware .biometryCurrentSet 키는 펌웨어 300초 상한이 있으므로 무기한 토글은 toggle-click 키 정책에서 동작한다.

import Foundation

public protocol AuthSessionToken: AnyObject, Sendable {
    func invalidate()
}

public enum BiometricAuthMode: Equatable, Sendable {
    /// One-time Touch ID verification for indefinite toggle-ON approval gate (manual OFF / screen-lock OFF).
    case toggle
    /// Legacy hardware ACL evaluation with macOS 300s reuse cap.
    case timed(TimeInterval)
}

public protocol BiometricUnlocker: Sendable {
    func unlock(mode: BiometricAuthMode, reason: String) async throws -> any AuthSessionToken
}

public enum UnlockSessionError: Error, Equatable, Sendable {
    case invalidDuration(TimeInterval)
    case alreadyAuthenticating
    case cancelledDuringAuthentication
    case authenticationFailed(String)
}

public struct UnlockSessionState: Equatable, Sendable {
    public let isUnlocked: Bool
    public let isAuthenticating: Bool
    public let isToggleMode: Bool
    public let unlockedAt: Date?
    public let expiresAt: Date?
    public let remainingSeconds: Int

    public init(
        isUnlocked: Bool,
        isAuthenticating: Bool,
        isToggleMode: Bool = true,
        unlockedAt: Date? = nil,
        expiresAt: Date? = nil,
        remainingSeconds: Int = 0
    ) {
        self.isUnlocked = isUnlocked
        self.isAuthenticating = isAuthenticating
        self.isToggleMode = isToggleMode
        self.unlockedAt = unlockedAt
        self.expiresAt = expiresAt
        self.remainingSeconds = remainingSeconds
    }
}

public actor UnlockSessionManager {
    public static let maxTimedDurationSeconds: TimeInterval = 300.0

    private let unlocker: any BiometricUnlocker
    private let clock: @Sendable () -> Date
    private var activeToken: (any AuthSessionToken)?
    private var activeMode: BiometricAuthMode = .toggle
    private var unlockedAt: Date?
    private var expiresAt: Date?
    private var isAuthenticating = false
    private var generation: UInt64 = 0

    public init(
        unlocker: any BiometricUnlocker,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.unlocker = unlocker
        self.clock = clock
    }

    public func state() -> UnlockSessionState {
        expireIfNeeded()
        guard activeToken != nil else {
            return UnlockSessionState(
                isUnlocked: false,
                isAuthenticating: isAuthenticating,
                isToggleMode: isCurrentModeToggle,
                unlockedAt: nil,
                expiresAt: nil,
                remainingSeconds: 0
            )
        }
        if let expiresAt {
            let remaining = max(0, Int(ceil(expiresAt.timeIntervalSince(clock()))))
            return UnlockSessionState(
                isUnlocked: remaining > 0,
                isAuthenticating: isAuthenticating,
                isToggleMode: false,
                unlockedAt: unlockedAt,
                expiresAt: expiresAt,
                remainingSeconds: remaining
            )
        }
        return UnlockSessionState(
            isUnlocked: true,
            isAuthenticating: isAuthenticating,
            isToggleMode: true,
            unlockedAt: unlockedAt,
            expiresAt: nil,
            remainingSeconds: 0
        )
    }

    /// Enables indefinite manual-toggle approval mode with a single Touch ID authentication.
    public func unlockToggle(
        reason: String = "enclave-ssh-queue 승인 토글 켜기 (직접 끌 때까지 유지)"
    ) async throws -> UnlockSessionState {
        try await unlock(mode: .toggle, reason: reason)
    }

    /// Backward-compatible timed unlock (1...300s) for legacy .biometryCurrentSet keys.
    public func unlock(
        duration: TimeInterval,
        reason: String = "enclave-ssh-queue 대기열 승인 세션 잠금 해제"
    ) async throws -> UnlockSessionState {
        try await unlock(mode: .timed(duration), reason: reason)
    }

    public func unlock(
        mode: BiometricAuthMode,
        reason: String = "enclave-ssh-queue 승인 토글 켜기"
    ) async throws -> UnlockSessionState {
        if case let .timed(duration) = mode {
            guard duration > 0, duration <= Self.maxTimedDurationSeconds else {
                throw UnlockSessionError.invalidDuration(duration)
            }
        }
        guard !isAuthenticating else {
            throw UnlockSessionError.alreadyAuthenticating
        }

        // Invalidate any previous session and capture monotonic generation to defend against actor reentrancy.
        lockNow()
        let attemptGeneration = generation
        isAuthenticating = true
        defer { isAuthenticating = false }

        do {
            let token = try await unlocker.unlock(mode: mode, reason: reason)
            // Actor reentrancy guard: if lockNow() was called while Touch ID was in flight, discard immediately.
            guard generation == attemptGeneration else {
                token.invalidate()
                throw UnlockSessionError.cancelledDuringAuthentication
            }
            let now = clock()
            self.activeToken = token
            self.activeMode = mode
            self.unlockedAt = now
            switch mode {
            case .toggle:
                self.expiresAt = nil
            case let .timed(duration):
                self.expiresAt = now.addingTimeInterval(duration)
            }
            return state()
        } catch let error as UnlockSessionError {
            throw error
        } catch {
            throw UnlockSessionError.authenticationFailed(error.localizedDescription)
        }
    }

    public func validToken() -> (any AuthSessionToken)? {
        expireIfNeeded()
        return activeToken
    }

    public func lockNow() {
        generation &+= 1
        if let token = activeToken {
            token.invalidate()
        }
        activeToken = nil
        unlockedAt = nil
        expiresAt = nil
    }

    private var isCurrentModeToggle: Bool {
        if case .toggle = activeMode { return true }
        return false
    }

    private func expireIfNeeded() {
        guard let expiresAt else { return }
        if clock() >= expiresAt {
            lockNow()
        }
    }
}
