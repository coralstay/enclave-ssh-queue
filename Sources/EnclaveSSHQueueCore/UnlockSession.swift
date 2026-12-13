// ---
// title: UnlockSession
// description: 단일 실행(Single-Flight) Touch ID 잠금 해제 세션 및 최대 5분 유효 기간·즉시 파기 상태 머신
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-14'
// updated_date: '2026-12-14'
// ---
// [왜] 동시 다중 Touch ID 요청으로 인한 교착을 구조적으로 차단하고, 사용자가 명시적으로 1회 인증한 짧은 세션 동안만
//   대기열 항목들을 마우스 클릭으로 하드웨어 서명한 뒤 창을 닫거나 만료되면 즉시 인증 컨텍스트를 파기해야 한다.
// [동작] BiometricUnlocker를 단일 실행으로 호출해 AuthSessionToken을 보관하고, 만료 시점 또는 lockNow() 호출 시 invalidate()한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 동시 잠금 해제 차단, 만료 자동 잠금, 즉시 잠금 파기 동작을 결정론적 시계로 검증한다.
// [한계] Apple LocalAuthentication 규격에 따라 최대 재사용 시간은 300초(5분)로 상한을 고정한다.

import Foundation

public protocol AuthSessionToken: AnyObject, Sendable {
    func invalidate()
}

public protocol BiometricUnlocker: Sendable {
    func unlock(duration: TimeInterval, reason: String) async throws -> any AuthSessionToken
}

public enum UnlockSessionError: Error, Equatable, Sendable {
    case invalidDuration(TimeInterval)
    case alreadyAuthenticating
    case authenticationFailed(String)
}

public struct UnlockSessionState: Equatable, Sendable {
    public let isUnlocked: Bool
    public let isAuthenticating: Bool
    public let expiresAt: Date?
    public let remainingSeconds: Int

    public init(
        isUnlocked: Bool,
        isAuthenticating: Bool,
        expiresAt: Date?,
        remainingSeconds: Int
    ) {
        self.isUnlocked = isUnlocked
        self.isAuthenticating = isAuthenticating
        self.expiresAt = expiresAt
        self.remainingSeconds = remainingSeconds
    }
}

public actor UnlockSessionManager {
    public static let maxDurationSeconds: TimeInterval = 300.0
    public static let defaultDurationSeconds: TimeInterval = 180.0

    private let unlocker: any BiometricUnlocker
    private let clock: @Sendable () -> Date
    private var activeToken: (any AuthSessionToken)?
    private var expiresAt: Date?
    private var isAuthenticating = false

    public init(
        unlocker: any BiometricUnlocker,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.unlocker = unlocker
        self.clock = clock
    }

    public func state() -> UnlockSessionState {
        expireIfNeeded()
        guard let expiresAt, activeToken != nil else {
            return UnlockSessionState(
                isUnlocked: false,
                isAuthenticating: isAuthenticating,
                expiresAt: nil,
                remainingSeconds: 0
            )
        }
        let remaining = max(0, Int(ceil(expiresAt.timeIntervalSince(clock()))))
        return UnlockSessionState(
            isUnlocked: remaining > 0,
            isAuthenticating: isAuthenticating,
            expiresAt: expiresAt,
            remainingSeconds: remaining
        )
    }

    public func unlock(
        duration: TimeInterval = UnlockSessionManager.defaultDurationSeconds,
        reason: String = "enclave-ssh-queue 대기열 승인 세션 잠금 해제"
    ) async throws -> UnlockSessionState {
        guard duration > 0, duration <= Self.maxDurationSeconds else {
            throw UnlockSessionError.invalidDuration(duration)
        }
        guard !isAuthenticating else {
            throw UnlockSessionError.alreadyAuthenticating
        }

        // Invalidate any previous session cleanly before issuing a new biometric prompt.
        lockNow()
        isAuthenticating = true
        defer { isAuthenticating = false }

        do {
            let token = try await unlocker.unlock(duration: duration, reason: reason)
            let now = clock()
            self.activeToken = token
            self.expiresAt = now.addingTimeInterval(duration)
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
        if let token = activeToken {
            token.invalidate()
        }
        activeToken = nil
        expiresAt = nil
    }

    private func expireIfNeeded() {
        guard let expiresAt else { return }
        if clock() >= expiresAt {
            lockNow()
        }
    }
}
