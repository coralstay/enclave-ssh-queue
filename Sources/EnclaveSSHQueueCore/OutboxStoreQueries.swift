// ---
// title: OutboxStoreQueries
// description: 아웃박스 메타데이터 갱신·조회 쿼리·0600 대기열 요약 스냅샷 파일 출력 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] OutboxStore의 읽기 쿼리, 일별/전체 감사 이력 조회, 주기·수동 만료 정리, pending-summary.md/json 스냅샷 기록을
//   스키마 초기화 및 트랜잭션 상태 머신과 분리해 쿼리 중복을 없애고 가독성을 높인다.
// [동작] 공통 SELECT 열 목록으로 단건·대기·일별·전체 완료 레코드를 조회하고, 진행 중(ENQUEUED/SIGNING) 행을 보호하며
//   만료/완료 이력 삭제와 0600 원자 스냅샷 출력을 수행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 아웃박스 조회·일별 범위·주기/수동 정리·무평문 저장 테스트로 검증한다.
// [한계] 인메모리 DB(:memory:)에서는 디스크 스냅샷 파일(pending-summary.*)을 기록하지 않는다.

import Darwin
import Foundation
import SQLite3

extension OutboxStore {
    public static let defaultAuditRetentionDays = 90
    public static let manualPrunePresetDays = 30

    private static let selectColumnsSQL = """
        id, status, key_id, key_name, key_fingerprint, key_policy,
        summary_title, summary_detail, command_summary, working_directory,
        session_id, terminal_window, caller_kind, peer_pid, peer_label,
        reason_summary, context_link_url, session_link_url,
        blast_radius_summary, blast_radius_json,
        created_at, updated_at, failure_reason
        """

    public func updateTerminalWindow(id: UUID, terminalWindow: String, at now: Date) throws {
        lock.lock()
        defer { lock.unlock() }
        try withImmediateTransactionLocked {
            let sql = "UPDATE outbox_requests SET terminal_window = ?, updated_at = ? WHERE id = ?;"
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("updateTerminalWindow prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, terminalWindow)
            sqlite3_bind_double(statement, 2, now.timeIntervalSince1970)
            bindText(statement, 3, id.uuidString)
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw lastErrorLocked("updateTerminalWindow step")
            }
        }
    }

    public func updateBlastRadius(id: UUID, summary: String, json _: String = "", at now: Date) throws {
        lock.lock()
        defer { lock.unlock() }
        try withImmediateTransactionLocked {
            let sql = "UPDATE outbox_requests SET blast_radius_summary = ?, blast_radius_json = ?, updated_at = ? WHERE id = ?;"
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("updateBlastRadius prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, summary)
            // Privacy boundary (Plan C): keep column schema-compatible while persisting zero raw diff/JSON on disk.
            bindText(statement, 2, "")
            sqlite3_bind_double(statement, 3, now.timeIntervalSince1970)
            bindText(statement, 4, id.uuidString)
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw lastErrorLocked("updateBlastRadius step")
            }
        }
    }

    public func updateReasonContext(
        id: UUID,
        reasonSummary: String,
        contextLinkURL: String,
        terminalWindow: String,
        at now: Date
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try withImmediateTransactionLocked {
            let sql = """
            UPDATE outbox_requests
            SET reason_summary = ?, context_link_url = ?, terminal_window = ?, updated_at = ?
            WHERE id = ?;
            """
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("updateReasonContext prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, reasonSummary)
            bindText(statement, 2, contextLinkURL)
            bindText(statement, 3, terminalWindow)
            sqlite3_bind_double(statement, 4, now.timeIntervalSince1970)
            bindText(statement, 5, id.uuidString)
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw lastErrorLocked("updateReasonContext step")
            }
        }
    }

    public func fetchRecord(id: UUID) throws -> OutboxRecord? {
        lock.lock()
        defer { lock.unlock() }
        let sql = "SELECT \(Self.selectColumnsSQL) FROM outbox_requests WHERE id = ? LIMIT 1;"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("fetchRecord prepare")
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, id.uuidString)
        return sqlite3_step(statement) == SQLITE_ROW ? decodeRow(statement) : nil
    }

    public func fetchRecentCompleted(limit: Int = 100) throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT \(Self.selectColumnsSQL)
        FROM outbox_requests
        WHERE status NOT IN (?, ?)
        ORDER BY updated_at DESC
        LIMIT ?;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("fetchRecentCompleted prepare")
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, OutboxStatus.enqueued.rawValue)
        bindText(statement, 2, OutboxStatus.signing.rawValue)
        sqlite3_bind_int(statement, 3, Int32(max(1, limit)))
        return collectRows(from: statement)
    }

    public func fetchPending(limit: Int = 64) throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT \(Self.selectColumnsSQL)
        FROM outbox_requests
        WHERE status IN (?, ?)
        ORDER BY created_at ASC
        LIMIT ?;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("fetchPending prepare")
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, OutboxStatus.enqueued.rawValue)
        bindText(statement, 2, OutboxStatus.signing.rawValue)
        sqlite3_bind_int(statement, 3, Int32(max(1, limit)))
        return collectRows(from: statement)
    }

    public func fetchRecentAll(limit: Int = 50) throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = "SELECT \(Self.selectColumnsSQL) FROM outbox_requests ORDER BY updated_at DESC LIMIT ?;"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("fetchRecentAll prepare")
        }
        defer { sqlite3_finalize(statement) }
        sqlite3_bind_int(statement, 1, Int32(max(1, limit)))
        return collectRows(from: statement)
    }

    /// Counts all completed audit records (excludes active ENQUEUED/SIGNING rows).
    public func countCompleted() throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT COUNT(*)
        FROM outbox_requests
        WHERE status NOT IN (?, ?);
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("countCompleted prepare")
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, OutboxStatus.enqueued.rawValue)
        bindText(statement, 2, OutboxStatus.signing.rawValue)
        guard sqlite3_step(statement) == SQLITE_ROW else {
            throw lastErrorLocked("countCompleted step")
        }
        return Int(sqlite3_column_int64(statement, 0))
    }

    /// Fetches all completed audit records within `[startInclusive, endExclusive)` without a hard row ceiling.
    public func fetchCompleted(from startInclusive: Date, to endExclusive: Date) throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT \(Self.selectColumnsSQL)
        FROM outbox_requests
        WHERE status NOT IN (?, ?)
          AND updated_at >= ?
          AND updated_at < ?
        ORDER BY updated_at DESC, id DESC;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("fetchCompleted(range) prepare")
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, OutboxStatus.enqueued.rawValue)
        bindText(statement, 2, OutboxStatus.signing.rawValue)
        sqlite3_bind_double(statement, 3, startInclusive.timeIntervalSince1970)
        sqlite3_bind_double(statement, 4, endExclusive.timeIntervalSince1970)
        return collectRows(from: statement)
    }

    /// Fetches all accumulated completed audit records ordered newest-first without a hard row ceiling.
    public func fetchAllCompleted() throws -> [OutboxRecord] {
        lock.lock()
        defer { lock.unlock() }
        let sql = """
        SELECT \(Self.selectColumnsSQL)
        FROM outbox_requests
        WHERE status NOT IN (?, ?)
        ORDER BY updated_at DESC, id DESC;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw lastErrorLocked("fetchAllCompleted prepare")
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, OutboxStatus.enqueued.rawValue)
        bindText(statement, 2, OutboxStatus.signing.rawValue)
        return collectRows(from: statement)
    }

    /// Deletes completed audit rows strictly older than `cutoffDate`. Never deletes active ENQUEUED/SIGNING rows.
    @discardableResult
    public func pruneCompleted(olderThan cutoffDate: Date) throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        let deletedCount = try withImmediateTransactionLocked {
            let sql = """
            DELETE FROM outbox_requests
            WHERE status NOT IN (?, ?)
              AND updated_at < ?;
            """
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("pruneCompleted prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, OutboxStatus.enqueued.rawValue)
            bindText(statement, 2, OutboxStatus.signing.rawValue)
            sqlite3_bind_double(statement, 3, cutoffDate.timeIntervalSince1970)
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw lastErrorLocked("pruneCompleted step")
            }
            return Int(sqlite3_changes(db))
        }
        if deletedCount > 0 && databasePath != ":memory:" {
            _ = try? execSQLLocked("PRAGMA wal_checkpoint(TRUNCATE);")
        }
        return deletedCount
    }

    /// Deletes all completed audit rows while strictly preserving active ENQUEUED/SIGNING rows.
    @discardableResult
    public func deleteAllCompleted() throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        let deletedCount = try withImmediateTransactionLocked {
            let sql = """
            DELETE FROM outbox_requests
            WHERE status NOT IN (?, ?);
            """
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw lastErrorLocked("deleteAllCompleted prepare")
            }
            defer { sqlite3_finalize(statement) }
            bindText(statement, 1, OutboxStatus.enqueued.rawValue)
            bindText(statement, 2, OutboxStatus.signing.rawValue)
            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw lastErrorLocked("deleteAllCompleted step")
            }
            return Int(sqlite3_changes(db))
        }
        if deletedCount > 0 && databasePath != ":memory:" {
            _ = try? execSQLLocked("PRAGMA wal_checkpoint(TRUNCATE);")
            _ = try? execSQLLocked("VACUUM;")
        }
        return deletedCount
    }

    /// Writes atomic 0600 `pending-summary.md` and `pending-summary.json` alongside `outbox.db`
    /// so any terminal hook can immediately read 1-line approval reasons and clickable links.
    public func writePendingSummarySnapshot(_ pending: [OutboxRecord]) {
        guard databasePath != ":memory:" else { return }
        let directoryURL = URL(fileURLWithPath: databasePath).deletingLastPathComponent()
        let markdownURL = directoryURL.appendingPathComponent("pending-summary.md")
        let jsonURL = directoryURL.appendingPathComponent("pending-summary.json")

        let markdownText = Self.renderPendingMarkdown(pending)
        Self.writePrivateSnapshot(data: Data(markdownText.utf8), to: markdownURL)

        let redactedRecords = pending.map(Self.redactDiskSnapshotRecord)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        if let jsonData = try? encoder.encode(redactedRecords) {
            Self.writePrivateSnapshot(data: jsonData, to: jsonURL)
        }
    }

    private func collectRows(from statement: OpaquePointer) -> [OutboxRecord] {
        var rows: [OutboxRecord] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            if let record = decodeRow(statement) {
                rows.append(record)
            }
        }
        return rows
    }

    private func decodeRow(_ statement: OpaquePointer) -> OutboxRecord? {
        guard let id = UUID(uuidString: colText(statement, 0)),
              let status = OutboxStatus(rawValue: colText(statement, 1)),
              let keyId = UUID(uuidString: colText(statement, 2))
        else { return nil }
        let policy = KeyApprovalPolicy(rawValue: colText(statement, 5)) ?? .toggleClick
        return OutboxRecord(
            id: id,
            status: status,
            keyId: keyId,
            keyName: colText(statement, 3),
            keyFingerprint: colText(statement, 4),
            keyPolicy: policy,
            summaryTitle: colText(statement, 6),
            summaryDetail: colText(statement, 7),
            commandSummary: colText(statement, 8),
            workingDirectory: colText(statement, 9),
            sessionID: colText(statement, 10),
            terminalWindow: colText(statement, 11),
            callerKind: colText(statement, 12),
            peerPID: sqlite3_column_int(statement, 13),
            peerLabel: colText(statement, 14),
            reasonSummary: colText(statement, 15),
            contextLinkURL: colText(statement, 16),
            sessionLinkURL: colText(statement, 17),
            blastRadiusSummary: colText(statement, 18),
            blastRadiusJSON: colText(statement, 19),
            createdAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 20)),
            updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 21)),
            failureReason: colOptionalText(statement, 22)
        )
    }

    private static func renderPendingMarkdown(_ pending: [OutboxRecord]) -> String {
        guard !pending.isEmpty else {
            return "대기 중인 승인 요청 없음.\n"
        }
        var lines: [String] = ["# 승인 대기 아웃박스 (\(pending.count)건)", ""]
        for item in pending {
            let reason = item.reasonSummary.isEmpty ? item.commandSummary : item.reasonSummary
            var line = "- [\(item.keyName)] (\(item.sessionID) · \(item.terminalWindow)) \(reason)"
            if !item.blastRadiusSummary.isEmpty {
                line += " · 폭발반경: \(item.blastRadiusSummary)"
            }
            if !item.contextLinkURL.isEmpty {
                line += " · [링크](\(item.contextLinkURL))"
            }
            if !item.sessionLinkURL.isEmpty && item.sessionLinkURL != item.contextLinkURL {
                line += " · [세션 로그](\(item.sessionLinkURL))"
            }
            lines.append(line)
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private static func redactDiskSnapshotRecord(_ item: OutboxRecord) -> OutboxRecord {
        OutboxRecord(
            id: item.id,
            status: item.status,
            keyId: item.keyId,
            keyName: item.keyName,
            keyFingerprint: item.keyFingerprint,
            keyPolicy: item.keyPolicy,
            summaryTitle: item.summaryTitle,
            summaryDetail: item.summaryDetail,
            commandSummary: item.commandSummary,
            workingDirectory: item.workingDirectory,
            sessionID: item.sessionID,
            terminalWindow: item.terminalWindow,
            callerKind: item.callerKind,
            peerPID: item.peerPID,
            peerLabel: item.peerLabel,
            reasonSummary: item.reasonSummary,
            contextLinkURL: item.contextLinkURL,
            sessionLinkURL: item.sessionLinkURL,
            blastRadiusSummary: item.blastRadiusSummary,
            blastRadiusJSON: "",
            createdAt: item.createdAt,
            updatedAt: item.updatedAt,
            failureReason: item.failureReason
        )
    }

    private static func writePrivateSnapshot(data: Data, to destinationURL: URL) {
        let directory = destinationURL.deletingLastPathComponent()
        let tempURL = directory.appendingPathComponent(".\(destinationURL.lastPathComponent).tmp-\(UUID().uuidString)")
        let fileDescriptor = open(tempURL.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
        guard fileDescriptor >= 0 else { return }

        var writeSucceeded = true
        data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let bytesWritten = write(fileDescriptor, baseAddress.advanced(by: offset), data.count - offset)
                if bytesWritten <= 0 {
                    writeSucceeded = false
                    break
                }
                offset += bytesWritten
            }
        }
        let closeResult = close(fileDescriptor)
        if writeSucceeded && closeResult == 0 {
            _ = chmod(tempURL.path, 0o600)
            if rename(tempURL.path, destinationURL.path) != 0 {
                unlink(tempURL.path)
            }
        } else {
            unlink(tempURL.path)
        }
    }
}
