// ---
// title: OutboxStore
// description: SQLite3 WAL 기반 영속 트랜잭션 아웃박스 원장 (초기화·스키마 마이그레이션·원자 상태 전이)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-17'
// updated_date: '2026-12-23'
// ---
// [왜] SSH 서명 요청이 동시에 쏟아질 때 메모리 배열만으로는 중복 클릭·이중 취소·앱 크래시 시 감사 추적과
//   단일 점유(Exactly-Once Claim)를 보장하기 어렵다. 영속 트랜잭션 아웃박스 원장으로 상태 전이를 원자화하되,
//   평문 대화 원문과 전체 Diff/JSON 본문은 디스크에 남기지 않고 최소 감사 메타데이터만 기록한다.
// [동작] macOS 내장 SQLite3(WAL·FULL 동기화)에 outbox_requests 테이블을 초기화하고 BEGIN IMMEDIATE 기반
//   원자 상태 전이와 고아 요청 복구를 수행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests에서 원자적 단일 점유, 중복 취소 멱등성, 재시작 고아 복구, 이력 영속성을 검증한다.
// [한계] 로컬 단일 호스트 프로세스용 SQLite 파일(0600)이며, 원격 복제나 다중 데몬 동시 쓰기는 범위 밖이다.

import Darwin
import Foundation
import SQLite3

internal let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public final class OutboxStore: @unchecked Sendable {
    public static func defaultDatabaseURL(
        baseDirectory: URL = SecureEnclaveKeyStore.defaultBaseDirectory()
    ) -> URL {
        baseDirectory.appendingPathComponent("outbox.db")
    }

    internal let lock = NSLock()
    internal var db: OpaquePointer?
    public let databasePath: String

    public init(databasePath: String) throws {
        self.databasePath = databasePath
        if databasePath != ":memory:" {
            let parentDir = URL(fileURLWithPath: databasePath).deletingLastPathComponent()
            try SecureEnclaveKeyStore.ensurePrivateDirectory(parentDir)
        }

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let openResult = sqlite3_open_v2(databasePath, &handle, flags, nil)
        guard openResult == SQLITE_OK, let openedHandle = handle else {
            let message = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "code \(openResult)"
            if let handle { sqlite3_close(handle) }
            throw OutboxStoreError.openFailed(message)
        }
        self.db = openedHandle

        if databasePath != ":memory:" {
            _ = chmod(databasePath, 0o600)
        }

        try initializeSchema()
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
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("recoverOrphans prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, OutboxStatus.abortedOnRestart.rawValue)
            sqlite3_bind_double(statement, 2, now.timeIntervalSince1970)
            bindText(statement, 3, OutboxStatus.enqueued.rawValue)
            bindText(statement, 4, OutboxStatus.signing.rawValue)
            guard sqlite3_step(statement) == SQLITE_DONE else {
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
                reason_summary, context_link_url, session_link_url,
                blast_radius_summary, blast_radius_json,
                created_at, updated_at, failure_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("insert prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindInsertRecord(statement, record: record)
            guard sqlite3_step(statement) == SQLITE_DONE else {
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

    public func markSplitRequested(id: UUID, reason: String, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.enqueued], to: .splitRequested, at: now, failureReason: reason)
    }

    public func markDisconnected(id: UUID, at now: Date) throws -> Bool {
        try transitionStatus(id: id, from: [.enqueued], to: .disconnected, at: now, failureReason: nil)
    }

    internal func withImmediateTransactionLocked<T>(_ body: () throws -> T) throws -> T {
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

    internal func execSQL(_ sql: String) throws {
        lock.lock()
        defer { lock.unlock() }
        try execSQLLocked(sql)
    }

    internal func execSQLLocked(_ sql: String) throws {
        var errorMessage: UnsafeMutablePointer<CChar>?
        let status = sqlite3_exec(db, sql, nil, nil, &errorMessage)
        if status != SQLITE_OK {
            let message = errorMessage.map { String(cString: $0) } ?? "code \(status)"
            if let errorMessage { sqlite3_free(errorMessage) }
            throw OutboxStoreError.statementFailed(message)
        }
    }

    internal func lastErrorLocked(_ context: String) -> OutboxStoreError {
        let message = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "unknown"
        return OutboxStoreError.statementFailed("\(context): \(message)")
    }

    internal func bindText(_ statement: OpaquePointer, _ index: Int32, _ value: String) {
        value.withCString { cString in
            _ = sqlite3_bind_text(statement, index, cString, -1, sqliteTransient)
        }
    }

    internal func colText(_ statement: OpaquePointer, _ index: Int32) -> String {
        guard let cString = sqlite3_column_text(statement, index) else { return "" }
        return String(cString: cString)
    }

    internal func colOptionalText(_ statement: OpaquePointer, _ index: Int32) -> String? {
        guard sqlite3_column_type(statement, index) != SQLITE_NULL,
              let cString = sqlite3_column_text(statement, index)
        else { return nil }
        return String(cString: cString)
    }

    private func initializeSchema() throws {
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
                reason_summary TEXT NOT NULL DEFAULT '',
                context_link_url TEXT NOT NULL DEFAULT '',
                session_link_url TEXT NOT NULL DEFAULT '',
                blast_radius_summary TEXT NOT NULL DEFAULT '',
                blast_radius_json TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                failure_reason TEXT
            );
            """
        )
        try migrateSchemaIfNeeded()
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
    }

    private func bindInsertRecord(_ statement: OpaquePointer, record: OutboxRecord) {
        bindText(statement, 1, record.id.uuidString)
        bindText(statement, 2, record.status.rawValue)
        bindText(statement, 3, record.keyId.uuidString)
        bindText(statement, 4, record.keyName)
        bindText(statement, 5, record.keyFingerprint)
        bindText(statement, 6, record.keyPolicy.rawValue)
        bindText(statement, 7, record.summaryTitle)
        bindText(statement, 8, record.summaryDetail)
        bindText(statement, 9, record.commandSummary)
        bindText(statement, 10, record.workingDirectory)
        bindText(statement, 11, record.sessionID)
        bindText(statement, 12, record.terminalWindow)
        bindText(statement, 13, record.callerKind)
        sqlite3_bind_int(statement, 14, record.peerPID)
        bindText(statement, 15, record.peerLabel)
        bindText(statement, 16, record.reasonSummary)
        bindText(statement, 17, record.contextLinkURL)
        bindText(statement, 18, record.sessionLinkURL)
        bindText(statement, 19, record.blastRadiusSummary)
        // Privacy boundary (Plan C): never persist raw diff / full BlastRadiusReport JSON blobs on disk.
        bindText(statement, 20, "")
        sqlite3_bind_double(statement, 21, record.createdAt.timeIntervalSince1970)
        sqlite3_bind_double(statement, 22, record.updatedAt.timeIntervalSince1970)
        if let reason = record.failureReason {
            bindText(statement, 23, reason)
        } else {
            sqlite3_bind_null(statement, 23)
        }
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
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("transitionStatus prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, target.rawValue)
            sqlite3_bind_double(statement, 2, now.timeIntervalSince1970)
            if let failureReason {
                bindText(statement, 3, failureReason)
            } else {
                sqlite3_bind_null(statement, 3)
            }
            bindText(statement, 4, id.uuidString)
            for (index, sourceStatus) in allowedSources.enumerated() {
                bindText(statement, Int32(5 + index), sourceStatus.rawValue)
            }
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw lastErrorLocked("transitionStatus step")
            }
            return sqlite3_changes(db) == 1
        }
    }

    private func migrateSchemaIfNeeded() throws {
        lock.lock()
        defer { lock.unlock() }
        var existingColumns: Set<String> = []
        var statement: OpaquePointer?
        if sqlite3_prepare_v2(db, "PRAGMA table_info(outbox_requests);", -1, &statement, nil) == SQLITE_OK,
           let statement
        {
            defer { sqlite3_finalize(statement) }
            while sqlite3_step(statement) == SQLITE_ROW {
                existingColumns.insert(colText(statement, 1))
            }
        }
        let additions: [(String, String)] = [
            ("reason_summary", "ALTER TABLE outbox_requests ADD COLUMN reason_summary TEXT NOT NULL DEFAULT '';"),
            ("context_link_url", "ALTER TABLE outbox_requests ADD COLUMN context_link_url TEXT NOT NULL DEFAULT '';"),
            ("session_link_url", "ALTER TABLE outbox_requests ADD COLUMN session_link_url TEXT NOT NULL DEFAULT '';"),
            ("blast_radius_summary", "ALTER TABLE outbox_requests ADD COLUMN blast_radius_summary TEXT NOT NULL DEFAULT '';"),
            ("blast_radius_json", "ALTER TABLE outbox_requests ADD COLUMN blast_radius_json TEXT NOT NULL DEFAULT '';"),
        ]
        for (columnName, ddl) in additions where !existingColumns.contains(columnName) {
            try execSQLLocked(ddl)
        }
    }
}
