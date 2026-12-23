// ---
// title: ApprovalQueueEnrichment
// description: 대기 요청 비동기 메타데이터 보강(1-depth 폭발 반경·iTerm2 창 제목) 및 읽기 전용 리프레시 확장
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 대기열 카드의 비동기 폭발 반경 분석, iTerm2 창 제목 보강, 피어 생존 여부 점검과 리프레시를
//   승인·거절 핵심 경로와 분리해 파일 길이와 블록 중첩 깊이를 5 이하로 유지한다.
// [동작] 전용 GCD IO 큐에서 Git 폭발 반경과 1줄 사유를 갱신하고 아웃박스 원장과 옵저버에 반영한다.
// [확인] Tests/EnclaveSSHQueueCoreTests의 refreshPending·폭발 반경 보강 테스트로 검증한다.
// [한계] iTerm2 창 제목 보강은 호스트 macOS 자동화 권한이 허용된 경우에만 동작한다.

import Darwin
import Foundation

extension ApprovalQueueCoordinator {
    /// Refreshes live 1-depth blast radius, 1-line Git reason summary, iTerm2 title, and peer liveness
    /// for one or all pending outbox items. Strictly read-only (never signs or approves).
    public func refreshPending(requestID: UUID? = nil, checkPeerLiveness: Bool = true) async -> RefreshPendingResult {
        sweepExpiredGateGrants(at: clock())
        let targets: [PendingSignRequest]
        if let requestID {
            targets = queue.map(\.request).filter { $0.id == requestID }
        } else {
            targets = queue.map(\.request)
        }
        guard !targets.isEmpty else {
            return RefreshPendingResult(refreshedCount: 0, prunedCount: 0)
        }

        var refreshedCount = 0
        var prunedCount = 0

        for target in targets {
            if checkPeerLiveness, isPeerProcessDead(pid: target.peer.pid) {
                await cancelDisconnectedRequest(id: target.id)
                prunedCount += 1
                continue
            }

            let refreshed = await computeRefreshedMetadata(for: target)
            guard let queueIndex = queue.firstIndex(where: { $0.request.id == target.id }) else {
                continue
            }
            queue[queueIndex].request = queue[queueIndex].request.withRefreshedMetadata(
                terminalWindow: refreshed.terminalWindow,
                reasonSummary: refreshed.reasonSummary,
                contextLinkURL: refreshed.contextLinkURL,
                blastRadius: refreshed.blastRadius
            )

            let now = clock()
            try? outboxStore?.updateBlastRadius(id: target.id, summary: refreshed.blastRadius.summaryLine, json: "", at: now)
            try? outboxStore?.updateReasonContext(
                id: target.id,
                reasonSummary: refreshed.reasonSummary,
                contextLinkURL: refreshed.contextLinkURL,
                terminalWindow: refreshed.terminalWindow,
                at: now
            )
            refreshedCount += 1
        }

        await notifyObservers()
        return RefreshPendingResult(refreshedCount: refreshedCount, prunedCount: prunedCount)
    }

    internal func spawnAsyncEnrichment(for pendingRequest: PendingSignRequest) {
        if resolveITermTitles, let itermUUID = pendingRequest.peer.sessionContext.itermSessionUUID {
            scheduleITermTitleLookup(
                requestID: pendingRequest.id,
                itermUUID: itermUUID,
                baseTitle: pendingRequest.terminalWindow
            )
        }
        if !pendingRequest.workingDirectory.isEmpty {
            scheduleBlastRadiusAnalysis(for: pendingRequest)
        }
    }

    private func scheduleITermTitleLookup(requestID: UUID, itermUUID: String, baseTitle: String) {
        metadataIOQueue.async {
            guard let liveTitle = PeerProcessInspector.resolveITerm2WindowTitle(sessionUUID: itermUUID) else {
                return
            }
            let enrichedTitle = "\(baseTitle) — \(liveTitle)"
            Task { await self.enrichTerminalTitle(requestID: requestID, terminalWindow: enrichedTitle) }
        }
    }

    private func scheduleBlastRadiusAnalysis(for pendingRequest: PendingSignRequest) {
        let requestID = pendingRequest.id
        let workingDirectory = pendingRequest.workingDirectory
        let commandSummary = pendingRequest.commandSummary
        let isCommitSigning = pendingRequest.payloadSummary.badgeTitle.contains("SSHSIG")
        metadataIOQueue.async {
            let report = BlastRadiusAnalyzer.analyze(
                workingDirectory: workingDirectory,
                commandSummary: commandSummary,
                isCommitSigning: isCommitSigning
            )
            guard !report.isEmpty else { return }
            Task { await self.enrichBlastRadius(requestID: requestID, report: report) }
        }
    }

    private func isPeerProcessDead(pid: Int32) -> Bool {
        guard pid > 1 else { return false }
        return kill(pid, 0) != 0 && errno == ESRCH
    }

    private func computeRefreshedMetadata(
        for target: PendingSignRequest
    ) async -> (blastRadius: BlastRadiusReport, reasonSummary: String, contextLinkURL: String, terminalWindow: String) {
        let shouldResolveITerm = resolveITermTitles
        let ioQueue = metadataIOQueue
        return await withCheckedContinuation { continuation in
            ioQueue.async {
                let isCommitSigning = target.payloadSummary.badgeTitle.contains("SSHSIG")
                let blastReport = target.workingDirectory.isEmpty
                    ? target.blastRadius
                    : BlastRadiusAnalyzer.analyze(
                        workingDirectory: target.workingDirectory,
                        commandSummary: target.commandSummary,
                        isCommitSigning: isCommitSigning
                    )
                let (newReason, newLink) = PeerProcessInspector.refreshReasonAndLink(
                    workingDirectory: target.workingDirectory,
                    commandSummary: target.commandSummary,
                    sessionLinkURL: target.sessionLinkURL,
                    existingReason: target.reasonSummary,
                    existingContextLink: target.contextLinkURL,
                    blastRadius: blastReport
                )
                let updatedTitle = Self.resolveRefreshedTerminalTitle(
                    for: target,
                    shouldResolveITerm: shouldResolveITerm
                )
                continuation.resume(returning: (blastReport, newReason, newLink, updatedTitle))
            }
        }
    }

    private nonisolated static func resolveRefreshedTerminalTitle(
        for target: PendingSignRequest,
        shouldResolveITerm: Bool
    ) -> String {
        guard shouldResolveITerm,
              let itermUUID = target.peer.sessionContext.itermSessionUUID,
              let liveTitle = PeerProcessInspector.resolveITerm2WindowTitle(sessionUUID: itermUUID)
        else { return target.terminalWindow }
        let baseTitle = target.peer.sessionContext.terminalWindow
        return baseTitle.isEmpty ? liveTitle : "\(baseTitle) — \(liveTitle)"
    }

    private func enrichTerminalTitle(requestID: UUID, terminalWindow: String) async {
        let now = clock()
        try? outboxStore?.updateTerminalWindow(id: requestID, terminalWindow: terminalWindow, at: now)
        if let queueIndex = queue.firstIndex(where: { $0.request.id == requestID }) {
            queue[queueIndex].request = queue[queueIndex].request.withTerminalWindow(terminalWindow)
            await notifyObservers()
            return
        }
        updateHistoryEntry(requestID: requestID) { previous in
            AuditLogEntry(
                id: previous.id,
                timestamp: previous.timestamp,
                outcome: previous.outcome,
                keyName: previous.keyName,
                payloadBadge: previous.payloadBadge,
                overviewText: previous.overviewText,
                callerKind: previous.callerKind,
                sessionID: previous.sessionID,
                terminalWindow: terminalWindow,
                peerLabel: previous.peerLabel,
                reasonSummary: previous.reasonSummary,
                contextLinkURL: previous.contextLinkURL,
                sessionLinkURL: previous.sessionLinkURL,
                blastRadiusSummary: previous.blastRadiusSummary
            )
        }
        await notifyObservers()
    }

    private func enrichBlastRadius(requestID: UUID, report: BlastRadiusReport) async {
        let now = clock()
        let summary = report.summaryLine
        try? outboxStore?.updateBlastRadius(id: requestID, summary: summary, json: "", at: now)
        if let queueIndex = queue.firstIndex(where: { $0.request.id == requestID }) {
            let currentRequest = queue[queueIndex].request
            let (updatedReason, updatedLink) = PeerProcessInspector.refreshReasonAndLink(
                workingDirectory: currentRequest.workingDirectory,
                commandSummary: currentRequest.commandSummary,
                sessionLinkURL: currentRequest.sessionLinkURL,
                existingReason: currentRequest.reasonSummary,
                existingContextLink: currentRequest.contextLinkURL,
                blastRadius: report
            )
            queue[queueIndex].request = currentRequest.withRefreshedMetadata(
                terminalWindow: currentRequest.terminalWindow,
                reasonSummary: updatedReason,
                contextLinkURL: updatedLink,
                blastRadius: report
            )
            try? outboxStore?.updateReasonContext(
                id: requestID,
                reasonSummary: updatedReason,
                contextLinkURL: updatedLink,
                terminalWindow: currentRequest.terminalWindow,
                at: now
            )
            await notifyObservers()
            return
        }
        updateHistoryEntry(requestID: requestID) { previous in
            AuditLogEntry(
                id: previous.id,
                timestamp: previous.timestamp,
                outcome: previous.outcome,
                keyName: previous.keyName,
                payloadBadge: previous.payloadBadge,
                overviewText: previous.overviewText,
                callerKind: previous.callerKind,
                sessionID: previous.sessionID,
                terminalWindow: previous.terminalWindow,
                peerLabel: previous.peerLabel,
                reasonSummary: previous.reasonSummary,
                contextLinkURL: previous.contextLinkURL,
                sessionLinkURL: previous.sessionLinkURL,
                blastRadiusSummary: summary
            )
        }
        await notifyObservers()
    }

    private func updateHistoryEntry(requestID: UUID, transform: (AuditLogEntry) -> AuditLogEntry) {
        guard let historyIndex = history.firstIndex(where: { $0.id == requestID }) else { return }
        history[historyIndex] = transform(history[historyIndex])
    }
}
