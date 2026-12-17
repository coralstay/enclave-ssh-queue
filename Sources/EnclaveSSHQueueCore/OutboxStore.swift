// ---
// title: OutboxStore
// description: SQLite3 WAL 기반 영속 트랜잭션 아웃박스 원장 (원자적 상태 전이·중복 서명 차단·재시작 고아 복구)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-17'
// ---
// [왜] SSH 서명 요청이 동시에 쏟아질 때 메모리 배열만으로는 중복 클릭·이중 취소·앱 크래시 시 감사 추적과
//   단일 점유(Exactly-Once Claim)를 보장하기 어렵다. 영속 트랜잭션 아웃박스 원장으로 모든 상태 전이를 원자화한다.
// [동작] macOS 내장 SQLite3(WAL·FULL 동기화)에 outbox_requests 테이블을 두고 BEGIN IMMEDIATE 기반
//   ENQUEUED -> SIGNING -> APPROVED/FAILED 및 REJECTED/DISCONNECTED/ABORTED_ON_RESTART 전이를 집행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 원자적 단일 점유, 중복 취소 멱등성, 재시작 고아 복구, 이력 영속성을 검증한다.
// [한계] 로컬 단일 호스트 프로세스용 SQLite 파일(0600)이며, 원격 복제나 다중 데몬 동시 쓰기는 범위 밖이다.

import Darwin
import Foundation
import SQLite3

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public enum OutboxStatus: String, Codable, Equatable, Sendable {
    case enqueued = "ENQUEUED"
    case signing = "SIGNING"
    case approved = "APPROVED"
    case autoApproved = "AUTO_APPROVED"
    case rejected = "REJECTED"
    case disconnected = "DISCONNECTED"
    case failed = "FAILED"
    case abortedOnRestart = "ABORTED_ON_RESTART"

    public var label: String {
        switch self {
        case .enqueued: return "대기 중"
        case .signing: return "서명 중"
        case .approved: return "승인됨"
        case .autoApproved: return "자동 승인(AI)"
        case .rejected: return "거절됨"
        case .disconnected: return "클라이언트 종료"
        case .failed: return "서명 실패"
        case .abortedOnRestart: return "재시작 회수"
        }
    }
}

public struct OutboxRecord: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let status: OutboxStatus
    public let keyId: UUID
    public let keyName: String
    public let keyFingerprint: String
    public let keyPolicy: KeyApprovalPolicy
    public let summaryTitle: String
    public let summaryDetail: String
    public let commandSummary: String
    public let workingDirectory: String
    public let sessionID: String
    public let terminalWindow: String
    public let callerKind: String
    public let peerPID: Int32
    public let peerLabel: String
    public let createdAt: Date
    public let updatedAt: Date
    public let failureReason: String?

    public init(
        id: UUID,
        status: OutboxStatus,
        keyId: UUID,
        keyName: String,
        keyFingerprint: String,
        keyPolicy: KeyApprovalPolicy,
        summaryTitle: String,
        summaryDetail: String,
        commandSummary: String,
        workingDirectory: String,
        sessionID: String,
        terminalWindow: String,
        callerKind: String,
        peerPID: Int32,
        peerLabel: String,
        createdAt: Date,
        updatedAt: Date,
        failureReason: String? = nil
    ) {
        self.id = id
        self.status = status
        self.keyId = keyId
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.keyPolicy = keyPolicy
        self.summaryTitle = summaryTitle
        self.summaryDetail = summaryDetail
        self.commandSummary = commandSummary
        self.workingDirectory = workingDirectory
        self.sessionID = sessionID
        self.terminalWindow = terminalWindow
        self.callerKind = callerKind
        self.peerPID = peerPID
        self.peerLabel = peerLabel
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.failureReason = failureReason
    }
}

public enum OutboxStoreError: Error, LocalizedError, Sendable {
    case openFailed(String)
    case statementFailed(String)

    public var errorDescription: String? {
        switch self {
        case let .openFailed(detail):
            return "아웃박스 SQLite 열기 실패: \(detail)"
        case let .statementFailed(detail):
            return "아웃박스 SQLite 실행 실패: \(detail)"
        }
    }
}

public final class OutboxStore: @unchecked Sendable {
    public static func defaultDatabaseURL(
        baseDirectory: URL = SecureEnclaveKeyStore.defaultBaseDirectory()
    ) -> URL {
        baseDirectory.appendingPathComponent("outbox.db")
    }

    private let lock = NSLock()
    private var db: OpaquePointer?
    public let databasePath: String

    public init(databasePath: String) throws {
        self.databasePath = databasePath
        if databasePath != ":memory:" {
            let parentDir = URL(fileURLWithPath: databasePath).deletingLastPathComponent()
            try SecureEnclaveKeyStore.ensurePrivateDirectory(parentDir)
        }

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(databasePath, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "code \(rc)"
            if let handle { sqlite3_close(handle) }
            throw OutboxStoreError.openFailed(msg)
        }
        self.db = opened

        if databasePath != ":memory:" {
            _ = chmod(databasePath, 0o600)
        }

        try execSQL("PRAGMA journal_mode=WAL;")
        try execSQL("PRAGMA synchronous=FULL;")
        try execSQL("PRAGMA busy_timeout=5000;")
        try execSQL(
            """
            CREATE TABLE IF NOT EXISTS outbox_requests (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                key_id TEXT NOT NULL,
                key_name TEXT NOT NULL,
                key_fingerprint TEXT NOT NULL,
                key_policy TEXT NOT NULL,
                summary_title TEXT NOT NULL,
                summary_detail TEXT NOT NULL,
                command_summary TEXT NOT NULL,
                working_directory TEXT NOT NULL,
                session_id TEXT NOT NULL,
                terminal_window TEXT NOT NULL,
                caller_kind TEXT NOT NULL,
                peer_pid INTEGER NOT NULL,
                peer_label TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                failure_reason TEXT
            );
            """
        )
        try execSQL(
            """
            CREATE INDEX IF NOT EXISTS idx_outbox_status_created
            ON outbox_requests (status, created_at DESC);
            """
        )
        try execSQL(
            """
            CREATE INDEX IF NOT EXISTS idx_outbox_updated
            ON outbox_requests (updated_at DESC);
            """
        )
        if databasePath != ":memory:" {
            _ = chmod(databasePath, 0o600)
            _ = chmod(databasePath + "-wal", 0o600)
            _ = chmod(databasePath + "-shm", 0o600)
        }
    }

    deinit {
        lock.lock()
        if let db {
            sqlite3_close(db)
            self.db = nil
        }
        lock.unlock()
    }

    /// Marks any leftover ENQUEUED or SIGNING rows from a previous crash/restart as ABORTED_ON_RESTART.
    @discardableResult
    public func recoverOrphansOnStartup(now: Date = Date()) throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        return try withImmediateTransactionLocked {
            let sql = """
            UPDATE outbox_requests
            SET status = ?, updated_at = ?, failure_reason = COALESCE(failure_reason, '프로세스 재시작으로 미완료 요청 회수')
            WHERE status IN (?, ?);
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw lastErrorLocked("recoverOrphans prepare")
            }
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, OutboxStatus.abortedOnRestart.rawValue)
            sqlite3_bind_double(stmt, 2, now.timeIntervalSince1970)
            bindText(stmt, 3, OutboxStatus.enqueued.rawValue)
            bindText(stmt, 4, OutboxStatus.signing.rawValue)
            guard sqlite3_step(stmt) == SQLITE_DONE else {
                throw lastErrorLocked("recoverOrphans step")
            }
            return Int(sqlite3_changes(db))
        }
    }

    public func insert(_ record: OutboxRecord) throws {
        lock.lock()
        defer { lock.unlock() }
        try withImmediateTransactionLocked {
            let sql = """
            INSERT INTO outbox_requests (
                id, status, key_id, key_name, key_fingerprint, key_policy,
                summary_title, summary_detail, command_summary, working_directory,
                session_id, terminal_window, caller_kind, peer_pid, peer_label,
                created_at, updated_at, failure_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw lastErrorLocked("insert prepare")
            }
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, record.id.uuidString)
            bindText(stmt, 2, record.status.rawValue)
            bindText(stmt, 3, record.keyId.uuidString)
            bindText(stmt, 4, record.keyName)
            bindText(stmt, 5, record.keyFingerprint)
            bindText(stmt, 6, record.keyPolicy.rawValue)
            bindText(stmt, 7, record.summaryTitle)
            bindText(stmt, 8, record.summaryDetail)
            bindText(stmt, 9, record.commandSummary)
            bindText(stmt, 10, record.workingDirectory)
            bindText(stmt, 11, record.sessionID)
            bindText(stmt, 12, record.terminalWindow)
            bindText(stmt, 13, record.callerKind)
            sqlite3_bind_int(stmt, 14, record.peerPID)
            bindText(stmt, 15, record.peerLabel)
            sqlite3_bind_double(stmt, 16, record.createdAt.timeIntervalSince1970)
            sqlite3_bind_double(stmt, 17, record.updatedAt.timeIntervalSince1970)
            if let reason = record.failureReason {
                bindText(stmt, 18, reason)
            } else {
                sqlite3_bind_null(stmt, 18)
            }
            guard sqlite3_step(stmt) == SQLITE_DONE else {
                throw lastErrorLocked("insert step")
            }
        }
    }

    /// Atomically transitions ENQUEUED -> SIGNING (exactly-once claim).
    public func claimForSigning(id: UUID, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.enqueued], to: .signing, at: now, failureReason: nil)
    }

    public func completeApproved(id: UUID, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.signing], to: .approved, at: now, failureReason: nil)
    }

    public func completeAutoApproved(id: UUID, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.signing], to: .autoApproved, at: now, failureReason: nil)
    }

    public func completeFailed(id: UUID, reason: String, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.enqueued, .signing], to: .failed, at: now, failureReason: reason)
    }

    public func markRejected(id: UUID, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.enqueued], to: .rejected, at: now, failureReason: nil)
    }

    public func markDisconnected(id: UUID, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.enqueued], to: .disconnected, at: now, failureReason: nil)
    }

    public func updateTerminalWindow(id: UUID, terminalWindow: String, at now: Date) throws {
        lock.lock()
        defer { lock.unlock() }
        try withImmediateTransactionLocked {
            let sql = "UPDATE outbox_requests SET terminal_window = ?, updated_at = ? WHERE id = ?;"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw lastErrorLocked("updateTerminalWindow prepare")
            }
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, terminalWindow)
            sqlite3_bind_double(stmt, 2, now.timeIntervalSince1970)
            bindText(stmt, 3, id.uuidString)
            guard sqlite3_step(stmt) == SQLITE_DONE else {
                throw lastErrorLocked("updateTerminalWindow step")
            }
        }
    }

    public func fetchRecord(id: UUID) throws -> OutboxRecord? {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT id, status, key_id, key_name, key_fingerprint, key_policy,
               summary_title, summary_detail, command_summary, working_directory,
               session_id, terminal_window, caller_kind, peer_pid, peer_label,
               created_at, updated_at, failure_reason
        FROM outbox_requests
        WHERE id = ?
        LIMIT 1;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw lastErrorLocked("fetchRecord prepare")
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, id.uuidString)
        if sqlite3_step(stmt) == SQLITE_ROW {
            return decodeRow(stmt)
        }
        return nil
    }

    public func fetchRecentCompleted(limit: Int = 100) throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT id, status, key_id, key_name, key_fingerprint, key_policy,
               summary_title, summary_detail, command_summary, working_directory,
               session_id, terminal_window, caller_kind, peer_pid, peer_label,
               created_at, updated_at, failure_reason
        FROM outbox_requests
        WHERE status NOT IN (?, ?)
        ORDER BY updated_at DESC
        LIMIT ?;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw lastErrorLocked("fetchRecentCompleted prepare")
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, OutboxStatus.enqueued.rawValue)
        bindText(stmt, 2, OutboxStatus.signing.rawValue)
        sqlite3_bind_int(stmt, 3, Int32(max(1, limit)))
        var rows: [OutboxRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let rec = decodeRow(stmt) {
                rows.append(rec)
            }
        }
        return rows
    }

    public func fetchRecentAll(limit: Int = 50) throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT id, status, key_id, key_name, key_fingerprint, key_policy,
               summary_title, summary_detail, command_summary, working_directory,
               session_id, terminal_window, caller_kind, peer_pid, peer_label,
               created_at, updated_at, failure_reason
        FROM outbox_requests
        ORDER BY updated_at DESC
        LIMIT ?;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw lastErrorLocked("fetchRecentAll prepare")
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(max(1, limit)))
        var rows: [OutboxRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let rec = decodeRow(stmt) {
                rows.append(rec)
            }
        }
        return rows
    }

    private func transitionStatus(
        id: UUID,
        from allowedSources: [OutboxStatus],
        to target: OutboxStatus,
        at now: Date,
        failureReason: String?
    ) throws -> Bool {
        guard !allowedSources.isEmpty else { return false }
        lock.lock()
        defer { lock.unlock() }
        return try withImmediateTransactionLocked {
            let placeholders = allowedSources.map { _ in "?" }.joined(separator: ", ")
            let sql = """
            UPDATE outbox_requests
            SET status = ?, updated_at = ?, failure_reason = ?
            WHERE id = ? AND status IN (\(placeholders));
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw lastErrorLocked("transitionStatus prepare")
            }
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, target.rawValue)
            sqlite3_bind_double(stmt, 2, now.timeIntervalSince1970)
            if let failureReason {
                bindText(stmt, 3, failureReason)
            } else {
                sqlite3_bind_null(stmt, 3)
            }
            bindText(stmt, 4, id.uuidString)
            for (idx, src) in allowedSources.enumerated() {
                bindText(stmt, Int32(5 + idx), src.rawValue)
            }
            guard sqlite3_step(stmt) == SQLITE_DONE else {
                throw lastErrorLocked("transitionStatus step")
            }
            return sqlite3_changes(db) == 1
        }
    }

    private func withImmediateTransactionLocked<T>(_ body: () throws -> T) throws -> T {
        try execSQLLocked("BEGIN IMMEDIATE;")
        do {
            let value = try body()
            try execSQLLocked("COMMIT;")
            return value
        } catch {
            _ = try? execSQLLocked("ROLLBACK;")
            throw error
        }
    }

    private func execSQL(_ sql: String) throws {
        lock.lock()
        defer { lock.unlock() }
        try execSQLLocked(sql)
    }

    private func execSQLLocked(_ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? "code \(rc)"
            if let errMsg { sqlite3_free(errMsg) }
            throw OutboxStoreError.statementFailed(msg)
        }
    }

    private func lastErrorLocked(_ context: String) -> OutboxStoreError {
        let msg = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "unknown"
        return OutboxStoreError.statementFailed("\(context): \(msg)")
    }

    private func bindText(_ stmt: OpaquePointer, _ index: Int32, _ value: String) {
        value.withCString { cstr in
            _ = sqlite3_bind_text(stmt, index, cstr, -1, sqliteTransient)
        }
    }

    private func colText(_ stmt: OpaquePointer, _ index: Int32) -> String {
        guard let cstr = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: cstr)
    }

    private func colOptionalText(_ stmt: OpaquePointer, _ index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let cstr = sqlite3_column_text(stmt, index)
        else { return nil }
        return String(cString: cstr)
    }

    private func decodeRow(_ stmt: OpaquePointer) -> OutboxRecord? {
        guard let id = UUID(uuidString: colText(stmt, 0)),
              let status = OutboxStatus(rawValue: colText(stmt, 1)),
              let keyId = UUID(uuidString: colText(stmt, 2))
        else { return nil }
        let policy = KeyApprovalPolicy(rawValue: colText(stmt, 5)) ?? .toggleClick
        return OutboxRecord(
            id: id,
            status: status,
            keyId: keyId,
            keyName: colText(stmt, 3),
            keyFingerprint: colText(stmt, 4),
            keyPolicy: policy,
            summaryTitle: colText(stmt, 6),
            summaryDetail: colText(stmt, 7),
            commandSummary: colText(stmt, 8),
            workingDirectory: colText(stmt, 9),
            sessionID: colText(stmt, 10),
            terminalWindow: colText(stmt, 11),
            callerKind: colText(stmt, 12),
            peerPID: sqlite3_column_int(stmt, 13),
            peerLabel: colText(stmt, 14),
            createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 15)),
            updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 16)),
            failureReason: colOptionalText(stmt, 17)
        )
    }
}
