// ---
// title: ApprovalQueueActions
// description: 대기열 승인·거절·일괄 처리·이탈 취소·하드웨어 서명·원장 기록 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-24'
// ---
// [왜] 승인·거절·일괄 처리·클라이언트 이탈 취소·하드웨어 서명 및 감사 원장 기록 로직을
//   ApprovalQueueCoordinator의 적재 코어와 메타데이터 보강 로직에서 분리해 유지보수성을 높인다.
// [동작] ENQUEUED -> SIGNING 단일 점유, 액터 밖 직렬 하드웨어 서명, PID 게이트 티켓 만료 회수 및 원장 기록을 수행한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 단일 서명·일괄 승인·이탈 멱등성 테스트로 검증한다.
// [한계] 실시간 폭발 반경·iTerm2 창 제목 보강과 리프레시는 ApprovalQueueEnrichment 확장이 담당한다.

import Foundation

extension ApprovalQueueCoordinator {
    public func approve(requestID: UUID) async -> Result<Void, ApprovalError> {
        sweepExpiredGateGrants(at: clock())
        guard let initialIndex = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return .failure(.requestNotFound(requestID))
        }
        let requiresUnlock = queue[initialIndex].request.approvalPolicy.requiresUnlockedSession

        var authToken: (any AuthSessionToken)?
        if requiresUnlock {
            guard let validToken = await unlockSession.validToken() else {
                await notifyObservers()
                return .failure(.sessionLocked)
            }
            authToken = validToken
        }

        guard let freshIndex = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return .failure(.requestNotFound(requestID))
        }
        let entry = queue[freshIndex]

        let claimTime = clock()
        if let outboxStore {
            let claimed = (try? outboxStore.claimForSigning(id: requestID, at: claimTime)) ?? false
            guard claimed else {
                return .failure(.requestNotFound(requestID))
            }
        }
        queue.remove(at: freshIndex)
        markResolved(requestID)

        switch entry.delivery {
        case let .preConnectGate(gateContinuation):
            let grant = GateApprovalGrant(
                originRequest: entry.request,
                boundPID: entry.request.peer.pid,
                expiresAt: claimTime.addingTimeInterval(gateGrantTTLSeconds)
            )
            gateGrants.append(grant)
            gateContinuation.resume(returning: GateServerReply(decision: .approved, message: "승인됨"))
            await notifyObservers()
            return .success(())

        case let .sshSign(payload, signContinuation):
            return await deliverApprovedSSHSign(
                request: entry.request,
                payload: payload,
                authToken: authToken,
                continuation: signContinuation
            )
        }
    }

    public func reject(requestID: UUID) async {
        guard let index = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return
        }
        let now = clock()
        _ = try? outboxStore?.markRejected(id: requestID, at: now)
        let entry = queue.remove(at: index)
        markResolved(requestID)
        entry.delivery.resumeFailureOrRejected(reason: "사용자가 요청을 거절했습니다.")
        recordHistory(from: entry.request, outcome: .rejected, at: now)
        await notifyObservers()
    }

    public func requestSplit(requestID: UUID, operatorNote: String? = nil) async -> Result<String, ApprovalError> {
        guard let index = queue.firstIndex(where: { $0.request.id == requestID }) else {
            return .failure(.requestNotFound(requestID))
        }
        let now = clock()
        let entry = queue.remove(at: index)
        let formattedFeedback = SplitFeedbackFormatter.formatGateFeedback(
            request: entry.request,
            operatorNote: operatorNote
        )
        let auditSummary = SplitFeedbackFormatter.auditReasonSummary(
            report: entry.request.blastRadius,
            operatorNote: operatorNote
        )
        _ = try? outboxStore?.markSplitRequested(id: requestID, reason: auditSummary, at: now)
        markResolved(requestID)
        entry.delivery.resumeSplitRequested(message: formattedFeedback)
        recordHistory(from: entry.request, outcome: .splitRequested, at: now)
        await notifyObservers()
        return .success(formattedFeedback)
    }

    public func approveAll() async -> (approved: Int, failed: Int, locked: Bool) {
        let requestIDs = queue.map(\.request.id)
        var approvedCount = 0
        var failedCount = 0
        for requestID in requestIDs {
            switch await approve(requestID: requestID) {
            case .success:
                approvedCount += 1
            case .failure(.sessionLocked):
                return (approvedCount, failedCount, true)
            case .failure:
                failedCount += 1
            }
        }
        return (approvedCount, failedCount, false)
    }

    public func rejectAll() async {
        let requestIDs = queue.map(\.request.id)
        for requestID in requestIDs {
            await reject(requestID: requestID)
        }
    }

    /// Idempotent client disconnect cancellation (never pollutes preCancelledIDs for already-resolved requests).
    public func cancelDisconnectedRequest(id: UUID) async {
        if let index = queue.firstIndex(where: { $0.request.id == id }) {
            let now = clock()
            _ = try? outboxStore?.markDisconnected(id: id, at: now)
            let entry = queue.remove(at: index)
            markResolved(id)
            entry.delivery.resumeFailureOrRejected(reason: "클라이언트 연결 종료")
            recordHistory(from: entry.request, outcome: .clientDisconnected, at: now)
            await notifyObservers()
            return
        }
        if resolvedIDsSet.contains(id) {
            return
        }
        preCancelledIDs.insert(id)
        if preCancelledIDs.count > maxPendingRequests * 4 {
            preCancelledIDs.removeFirst()
        }
    }

    internal func sweepExpiredGateGrants(at now: Date) {
        guard !gateGrants.isEmpty else { return }
        let expiredGrants = gateGrants.filter { $0.expiresAt <= now }
        guard !expiredGrants.isEmpty else { return }
        gateGrants.removeAll { $0.expiresAt <= now }
        let reason = "게이트 승인 후 \(Int(gateGrantTTLSeconds))초 내 SSH 서명 요청이 도착하지 않았습니다."
        for grant in expiredGrants {
            _ = try? outboxStore?.completeFailed(id: grant.originRequest.id, reason: reason, at: now)
            recordHistory(from: grant.originRequest, outcome: .signingFailed(reason), at: now)
        }
    }

    internal func performHardwareSignOffActor(
        keyId: UUID,
        payload: Data,
        authToken: (any AuthSessionToken)?
    ) async throws -> Data {
        let signerRef = self.signer
        let queueRef = self.hardwareSignQueue
        return try await withCheckedThrowingContinuation { continuation in
            queueRef.async {
                do {
                    let signature = try signerRef.sign(keyId: keyId, payload: payload, authToken: authToken)
                    continuation.resume(returning: signature)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    internal func markResolved(_ id: UUID) {
        preCancelledIDs.remove(id)
        if resolvedIDsSet.insert(id).inserted {
            resolvedIDsOrder.append(id)
            if resolvedIDsOrder.count > Self.maxTrackedResolvedIDs {
                let evictedID = resolvedIDsOrder.removeFirst()
                resolvedIDsSet.remove(evictedID)
            }
        }
    }

    internal func makeOutboxRecord(
        from request: PendingSignRequest,
        status: OutboxStatus,
        at now: Date,
        failureReason: String? = nil
    ) -> OutboxRecord {
        OutboxRecord(
            id: request.id,
            status: status,
            keyId: request.keyId,
            keyName: request.keyName,
            keyFingerprint: request.keyFingerprint,
            keyPolicy: request.approvalPolicy,
            summaryTitle: request.payloadSummary.badgeTitle,
            summaryDetail: request.payloadSummary.detailText,
            commandSummary: request.commandSummary,
            workingDirectory: request.workingDirectory,
            sessionID: request.sessionID,
            terminalWindow: request.terminalWindow,
            callerKind: request.callerKind,
            peerPID: request.peer.pid,
            peerLabel: request.peer.displayLabel,
            reasonSummary: request.reasonSummary,
            contextLinkURL: request.contextLinkURL,
            sessionLinkURL: request.sessionLinkURL,
            blastRadiusSummary: request.blastRadius.summaryLine,
            blastRadiusJSON: "",
            createdAt: request.createdAt,
            updatedAt: now,
            failureReason: failureReason
        )
    }

    internal func recordHistory(from request: PendingSignRequest, outcome: DecisionOutcome, at now: Date) {
        let item = AuditLogEntry(
            id: request.id,
            timestamp: now,
            outcome: outcome,
            keyName: request.keyName,
            payloadBadge: request.payloadSummary.badgeTitle,
            overviewText: request.overviewLine,
            callerKind: request.callerKind,
            sessionID: request.sessionID,
            terminalWindow: request.terminalWindow,
            peerLabel: request.peer.displayLabel,
            reasonSummary: request.reasonSummary,
            contextLinkURL: request.contextLinkURL,
            sessionLinkURL: request.sessionLinkURL,
            blastRadiusSummary: request.blastRadius.summaryLine
        )
        refreshTodayHistoryIfDayChanged(at: now)
        if outboxStore != nil {
            let todayWindow = AuditLogCalendarWindow.dayBounds(containing: now, calendar: calendar)
            if item.timestamp >= todayWindow.startInclusive && item.timestamp < todayWindow.endExclusive {
                history.insert(item, at: 0)
            }
            let incrementedTotalCount = totalHistoryCount + 1
            totalHistoryCount = (try? outboxStore?.countCompleted()) ?? incrementedTotalCount
        } else {
            history.insert(item, at: 0)
            if maxHistoryEntries > 0 && history.count > maxHistoryEntries {
                history.removeLast(history.count - maxHistoryEntries)
            }
            totalHistoryCount = history.count
        }
    }

    internal func notifyObservers() async {
        let currentSnapshot = await snapshot()
        if let outboxStore {
            let now = clock()
            let pendingRecords = currentSnapshot.pending.map { makeOutboxRecord(from: $0, status: .enqueued, at: now) }
            outboxStore.writePendingSummarySnapshot(pendingRecords)
        }
        for handler in observers.values {
            handler(currentSnapshot)
        }
    }

    private func deliverApprovedSSHSign(
        request: PendingSignRequest,
        payload: Data,
        authToken: (any AuthSessionToken)?,
        continuation: CheckedContinuation<SSHAgentResponse, Never>
    ) async -> Result<Void, ApprovalError> {
        await notifyObservers()
        do {
            let signatureBlob = try await performHardwareSignOffActor(
                keyId: request.keyId,
                payload: payload,
                authToken: authToken
            )
            let doneAt = clock()
            _ = try? outboxStore?.completeApproved(id: request.id, at: doneAt)
            continuation.resume(returning: .signResponse(signatureBlob: signatureBlob))
            recordHistory(from: request, outcome: .approved, at: doneAt)
            await notifyObservers()
            return .success(())
        } catch {
            let failAt = clock()
            let message = error.localizedDescription
            _ = try? outboxStore?.completeFailed(id: request.id, reason: message, at: failAt)
            continuation.resume(returning: .failure)
            recordHistory(from: request, outcome: .signingFailed(message), at: failAt)
            await notifyObservers()
            return .failure(.signingFailed(message))
        }
    }
}
