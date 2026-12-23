// ---
// title: LockedValueBox
// description: OSAllocatedUnfairLock 기반 Sendable 동기화 값 상자
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 비동기 파이프 드레인·게이트 응답·회로 차단기에서 수동 NSLock 잠금 상자가 중복 정의되어
//   유지보수 비용과 안전성 감사 신호가 늘어나는 문제를 macOS 14 표준 OSAllocatedUnfairLock으로 제거한다.
// [동작] Sendable 값을 OSAllocatedUnfairLock으로 감싸 스레드 안전한 읽기·쓰기·원자적 갱신 연산을 제공한다.
// [확인] Swift 6 엄격 동시성 컴파일과 make test(41건) 통과로 경합 없는 동작을 검증한다.
// [한계] macOS 13 이상(os 프레임워크 OSAllocatedUnfairLock)에서만 사용할 수 있으며 내부 값은 Sendable이어야 한다.

import os

internal struct LockedValueBox<Value: Sendable>: Sendable {
    private let stateLock: OSAllocatedUnfairLock<Value>

    internal init(_ initialValue: Value) {
        self.stateLock = OSAllocatedUnfairLock(initialState: initialValue)
    }

    internal func set(_ newValue: Value) {
        stateLock.withLock { lockedValue in
            lockedValue = newValue
        }
    }

    internal func get() -> Value {
        stateLock.withLock { lockedValue in
            lockedValue
        }
    }

    internal func withLock<Result: Sendable>(_ body: @Sendable (inout Value) -> Result) -> Result {
        stateLock.withLock(body)
    }
}
