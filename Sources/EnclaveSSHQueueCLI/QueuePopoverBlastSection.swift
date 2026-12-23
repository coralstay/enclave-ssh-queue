// ---
// title: QueuePopoverBlastSection
// description: 승인 카드 내 영향 범위 요약·펼침 뷰·분할 커밋 목록·P4Merge 상세보기 및 파일 링크 컴포넌트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] QueuePopoverView에서 가장 깊은 중첩(11단계)을 유발하던 영향 범위 DisclosureGroup과
//   커밋·수정 파일·참조 파일 목록 및 P4Merge 상세보기 컨트롤을 독립 컴포넌트로 분해해 중첩 깊이를 5 이하로 유지한다.
// [동작] 수정 파일·줄 변경량·심볼·연관 참조 파일 목록을 렌더링하고 P4Merge 불변 Diff 실행 버튼/메뉴를 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 팝오버에서 영향 범위 펼침·상세보기 P4Merge 실행으로 검증한다.
// [한계] macOS 14 이상 SwiftUI 데스크톱 레이아웃 전용이다.

import EnclaveSSHQueueCore
import SwiftUI

internal struct BlastDisplayRow: Identifiable {
    enum Kind {
        case modified(impact: BlastRadiusFileImpact, isGenerated: Bool)
        case reference(parentFile: String, ref: BlastRadiusReference)
        case emptyReference(parentFile: String)
    }

    let id: String
    let kind: Kind
}

internal func flattenBlastRows(_ report: BlastRadiusReport) -> [BlastDisplayRow] {
    var rows: [BlastDisplayRow] = []
    rows.reserveCapacity(report.impacts.count * 2)
    for impact in report.impacts {
        let isGenerated = ApprovalSlicePolicy.isGeneratedPath(impact.modifiedFile)
        rows.append(
            BlastDisplayRow(
                id: "mod::\(impact.modifiedFile)",
                kind: .modified(impact: impact, isGenerated: isGenerated)
            )
        )
        if impact.references.isEmpty {
            rows.append(
                BlastDisplayRow(
                    id: "noref::\(impact.modifiedFile)",
                    kind: .emptyReference(parentFile: impact.modifiedFile)
                )
            )
            continue
        }
        for reference in impact.references {
            rows.append(
                BlastDisplayRow(
                    id: "ref::\(impact.modifiedFile)::\(reference.file)",
                    kind: .reference(parentFile: impact.modifiedFile, ref: reference)
                )
            )
        }
    }
    return rows
}

internal func blastRadiusTooltip(_ report: BlastRadiusReport) -> String {
    guard !report.isEmpty else { return "이 서명 요청을 승인합니다." }
    var lines = [report.summaryLine]
    if let guidance = report.workSlice.budgetGuidance {
        lines.append(guidance)
    }
    let maxPreview = 10
    if !report.modifiedSymbols.isEmpty {
        let shown = report.modifiedSymbols.prefix(maxPreview).joined(separator: ", ")
        let suffix = report.modifiedSymbols.count > maxPreview ? " … (총 \(report.modifiedSymbols.count)개 — 아래 펼침에서 전수 확인)" : ""
        lines.append("수정 함수(\(report.modifiedSymbols.count)): \(shown)\(suffix)")
    }
    if !report.modifiedFiles.isEmpty {
        let shown = report.modifiedFiles.prefix(maxPreview).joined(separator: ", ")
        let suffix = report.modifiedFiles.count > maxPreview ? " … (총 \(report.modifiedFiles.count)개 — 아래 펼침에서 전수 확인)" : ""
        lines.append("수정 파일(\(report.modifiedFiles.count)): \(shown)\(suffix)")
    }
    if !report.referencingFiles.isEmpty {
        let shown = report.referencingFiles.prefix(maxPreview).joined(separator: ", ")
        let suffix = report.referencingFiles.count > maxPreview ? " … (총 \(report.referencingFiles.count)개 — 아래 펼침에서 전수 확인)" : ""
        lines.append("1-depth 참조(\(report.referencingFiles.count)): \(shown)\(suffix)")
    }
    return lines.joined(separator: "\n")
}

struct BlastRadiusDisclosureView: View {
    @ObservedObject var viewModel: QueueViewModel
    let requestID: UUID
    let report: BlastRadiusReport

    private var isExpandedBinding: Binding<Bool> {
        Binding(
            get: { viewModel.isImpactExpanded(for: requestID) },
            set: { viewModel.setImpactExpanded($0, for: requestID) }
        )
    }

    var body: some View {
        let slice = report.workSlice
        let flatRows = flattenBlastRows(report)
        let isExpanded = viewModel.isImpactExpanded(for: requestID)
        return VStack(alignment: .leading, spacing: 4) {
            DisclosureGroup(isExpanded: isExpandedBinding) {
                BlastDisclosureBodyView(viewModel: viewModel, report: report, slice: slice, flatRows: flatRows)
            } label: {
                BlastDisclosureHeaderView(report: report)
            }
            if !isExpanded {
                BlastCompactPreviewListView(impacts: report.impacts)
            }
        }
        .padding(6)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(report.isLargeChange() ? Color.red.opacity(0.08) : Color.orange.opacity(0.08))
        )
    }
}

private struct BlastCompactPreviewListView: View {
    let impacts: [BlastRadiusFileImpact]

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Array(impacts.prefix(3).enumerated()), id: \.offset) { _, impact in
                Text(formatCompactImpactLine(impact))
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            if impacts.count > 3 {
                Text("… 외 \(impacts.count - 3)개 수정 파일 (펼쳐서 전체 보기)")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.leading, 16)
    }

    private func formatCompactImpactLine(_ impact: BlastRadiusFileImpact) -> String {
        let isGenerated = ApprovalSlicePolicy.isGeneratedPath(impact.modifiedFile)
        let prefix = isGenerated ? "G" : impact.changeKind.rawValue
        var segments: [String] = ["\(prefix) \(impact.modifiedFile)"]
        if !impact.lineDeltaBadge.isEmpty {
            segments.append("(\(impact.lineDeltaBadge))")
        }
        if !impact.modifiedSymbols.isEmpty {
            let symbolPreview = impact.modifiedSymbols.prefix(2).joined(separator: ", ")
            segments.append("[\(symbolPreview)]")
        }
        if let primaryReference = selectPrimaryReference(from: impact.references) {
            let extraCount = impact.references.count - 1
            let extraSuffix = extraCount > 0 ? " 외 \(extraCount)" : ""
            segments.append("← \(primaryReference.file)\(extraSuffix)")
        }
        return segments.joined(separator: " ")
    }

    private func selectPrimaryReference(from references: [BlastRadiusReference]) -> BlastRadiusReference? {
        references.max { lhs, rhs in
            if lhs.analysisTier.rank != rhs.analysisTier.rank {
                return lhs.analysisTier.rank < rhs.analysisTier.rank
            }
            if lhs.callerSymbols.isEmpty != rhs.callerSymbols.isEmpty {
                return lhs.callerSymbols.isEmpty && !rhs.callerSymbols.isEmpty
            }
            return lhs.file > rhs.file
        }
    }
}

/// Top-level 1-click P4Merge launcher placed directly on each pending request card.
/// Opens P4Merge immediately for a single modified file, or opens a file picker menu when multiple files changed.
struct OpenP4MergeDetailControl: View {
    @ObservedObject var viewModel: QueueViewModel
    let report: BlastRadiusReport

    var body: some View {
        if report.impacts.count == 1, let singleImpact = report.impacts.first {
            Button {
                viewModel.openBlastFile(
                    report: report,
                    relativePath: singleImpact.modifiedFile,
                    oldRelativePath: singleImpact.oldPath,
                    isReferenceOnly: false,
                    matchedSymbols: singleImpact.modifiedSymbols
                )
            } label: {
                Label("상세보기 (P4Merge)", systemImage: "rectangle.split.2x1")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(viewModel.isRefreshing)
            .help("P4Merge로 불변 Diff 열기: \(singleImpact.modifiedFile)")
        } else if report.impacts.count > 1 {
            Menu {
                Section("수정 파일 (\(report.impacts.count))") {
                    ForEach(report.impacts, id: \.modifiedFile) { impact in
                        Button(menuLabel(for: impact)) {
                            viewModel.openBlastFile(
                                report: report,
                                relativePath: impact.modifiedFile,
                                oldRelativePath: impact.oldPath,
                                isReferenceOnly: false,
                                matchedSymbols: impact.modifiedSymbols
                            )
                        }
                    }
                }
                if !report.referencingFiles.isEmpty {
                    Section("연관 파일 (\(report.referencingFiles.count))") {
                        ForEach(Array(report.referencingFiles.prefix(15)), id: \.self) { referenceFile in
                            Button("↳ \(referenceFile)") {
                                viewModel.openBlastFile(
                                    report: report,
                                    relativePath: referenceFile,
                                    oldRelativePath: nil,
                                    isReferenceOnly: true
                                )
                            }
                        }
                    }
                }
            } label: {
                Label("상세보기 (P4Merge)", systemImage: "rectangle.split.2x1")
            }
            .controlSize(.small)
            .disabled(viewModel.isRefreshing)
            .help("수정·연관 파일 중 하나를 선택해 P4Merge 불변 Diff로 엽니다.")
        }
    }

    private func menuLabel(for impact: BlastRadiusFileImpact) -> String {
        let deltaSuffix = impact.lineDeltaBadge.isEmpty ? "" : " (\(impact.lineDeltaBadge))"
        return "\(impact.changeKind.rawValue) \(impact.modifiedFile)\(deltaSuffix)"
    }
}

private struct BlastDisclosureHeaderView: View {
    let report: BlastRadiusReport

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: report.isLargeChange() ? "exclamationmark.triangle.fill" : "scope")
                .font(.caption2)
                .foregroundStyle(report.isLargeChange() ? .red : .orange)
            Text(report.disclosureHeaderLine)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
            Text(report.analysisTierBadge)
                .font(.caption2.monospaced().weight(.semibold))
                .foregroundStyle(tierBadgeColor(for: report.analysisTier))
                .padding(.horizontal, 4)
                .padding(.vertical, 1)
                .background(Capsule().fill(tierBadgeColor(for: report.analysisTier).opacity(0.14)))
            if report.isLargeChange() {
                Text("분할 권장")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.red)
                    .padding(.horizontal, 4)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(Color.red.opacity(0.14)))
            }
        }
    }

    private func tierBadgeColor(for tier: CallGraphAnalysisTier) -> Color {
        switch tier {
        case .semantic: return .green
        case .ast: return .blue
        case .lexical: return .secondary
        }
    }
}

private struct BlastDisclosureBodyView: View {
    @ObservedObject var viewModel: QueueViewModel
    let report: BlastRadiusReport
    let slice: WorkSliceSummary
    let flatRows: [BlastDisplayRow]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let guidance = slice.budgetGuidance {
                BlastBudgetGuidanceBanner(guidance: guidance)
            }
            if slice.commits.count > 1 {
                BlastCommitListSection(commits: slice.commits)
            }
            BlastFlatRowsListView(viewModel: viewModel, report: report, flatRows: flatRows)
        }
        .padding(.top, 4)
    }
}

private struct BlastBudgetGuidanceBanner: View {
    let guidance: String

    var body: some View {
        HStack(alignment: .top, spacing: 5) {
            Image(systemName: "scissors")
                .font(.caption2)
                .foregroundStyle(.red)
            Text(guidance)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(6)
        .background(RoundedRectangle(cornerRadius: 5).fill(Color.red.opacity(0.10)))
    }
}

private struct BlastCommitListSection: View {
    let commits: [SliceCommitInfo]

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("분할 커밋 목록 (\(commits.count)건 · 전수 표시)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            BlastCommitScrollListView(commits: commits)
                .frame(maxHeight: commits.count > 4 ? 110 : .infinity)
        }
        .padding(.bottom, 2)
    }
}

private struct BlastCommitScrollListView: View {
    let commits: [SliceCommitInfo]

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 2) {
                ForEach(Array(commits.enumerated()), id: \.offset) { _, commit in
                    BlastCommitRowView(commit: commit)
                }
            }
        }
    }
}

private struct BlastCommitRowView: View {
    let commit: SliceCommitInfo

    var body: some View {
        HStack(spacing: 4) {
            Text(commit.shortSHA)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
            if let tag = commit.workTag {
                Text(tag.badgeLabel)
                    .font(.caption2.monospaced().weight(.semibold))
                    .foregroundStyle(.indigo)
            }
            Text(commit.subject)
                .font(.caption2)
                .lineLimit(1)
                .truncationMode(.tail)
            Spacer()
            Text("\(commit.humanFileCount)파일")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(commit.exceedsBudget ? .red : .secondary)
        }
    }
}

private struct BlastFlatRowsListView: View {
    @ObservedObject var viewModel: QueueViewModel
    let report: BlastRadiusReport
    let flatRows: [BlastDisplayRow]

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 3) {
                ForEach(flatRows) { row in
                    BlastSingleRowView(viewModel: viewModel, report: report, row: row)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxHeight: 240)
    }
}

private struct BlastSingleRowView: View {
    @ObservedObject var viewModel: QueueViewModel
    let report: BlastRadiusReport
    let row: BlastDisplayRow

    var body: some View {
        switch row.kind {
        case let .modified(impact, isGenerated):
            let prefix = isGenerated ? "G" : impact.changeKind.rawValue
            let deltaPart = impact.lineDeltaBadge.isEmpty ? "" : "(\(impact.lineDeltaBadge)) "
            let symbolPart = impact.modifiedSymbols.isEmpty
                ? (isGenerated ? "[generated]" : (impact.changeKind == .deleted ? "[삭제됨]" : ""))
                : "[\(impact.modifiedSymbols.joined(separator: ", "))]"
            let renamePart = impact.oldPath.map { " ← \($0)" } ?? ""
            BlastFileLinkRowView(
                viewModel: viewModel,
                report: report,
                relativePath: impact.modifiedFile,
                oldRelativePath: impact.oldPath,
                prefix: prefix,
                detail: (deltaPart + symbolPart + renamePart).trimmingCharacters(in: .whitespaces),
                isReferenceOnly: false,
                matchedSymbols: impact.modifiedSymbols
            )
        case let .reference(_, reference):
            let matchedDetail = formatPopoverReferenceDetail(reference)
            BlastFileLinkRowView(
                viewModel: viewModel,
                report: report,
                relativePath: reference.file,
                oldRelativePath: nil,
                prefix: reference.depth >= 2 ? "  ↳2" : "  ↳",
                detail: matchedDetail,
                isReferenceOnly: true,
                matchedSymbols: reference.matchedSymbols
            )
        case .emptyReference:
            Text("    ↳ \(report.maxDepth)-depth 참조 파일 없음")
                .font(.caption2)
                .foregroundStyle(.tertiary)
        }
    }

    private func formatPopoverReferenceDetail(_ reference: BlastRadiusReference) -> String {
        var parts: [String] = []
        if !reference.callerSymbols.isEmpty {
            parts.append(reference.callerSymbols.prefix(3).joined(separator: ", "))
        }
        if !reference.matchedSymbols.isEmpty {
            parts.append("→ \(reference.matchedSymbols.joined(separator: ", "))")
        }
        guard !parts.isEmpty else { return "" }
        return "(\(parts.joined(separator: " ")))"
    }
}

private struct BlastFileLinkRowView: View {
    @ObservedObject var viewModel: QueueViewModel
    let report: BlastRadiusReport
    let relativePath: String
    let oldRelativePath: String?
    let prefix: String
    let detail: String
    let isReferenceOnly: Bool
    let matchedSymbols: [String]

    var body: some View {
        HStack(spacing: 4) {
            Button {
                viewModel.openBlastFile(
                    report: report,
                    relativePath: relativePath,
                    oldRelativePath: oldRelativePath,
                    isReferenceOnly: isReferenceOnly,
                    matchedSymbols: matchedSymbols
                )
            } label: {
                BlastFileLinkLabelView(
                    prefix: prefix,
                    relativePath: relativePath,
                    detail: detail,
                    isLoading: viewModel.loadingBlastFileKey == "\(isReferenceOnly ? "ref" : "mod")::\(relativePath)"
                )
            }
            .buttonStyle(.link)
            .help("클릭 시 P4Merge로 불변 Diff/파일 열기: \(relativePath)")
            Spacer(minLength: 2)
        }
    }
}

private struct BlastFileLinkLabelView: View {
    let prefix: String
    let relativePath: String
    let detail: String
    let isLoading: Bool

    var body: some View {
        HStack(spacing: 4) {
            Text(prefix)
                .font(.caption2.monospaced().weight(.bold))
                .foregroundStyle(badgeColor(for: prefix))
            Text(relativePath)
                .font(.caption2.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
            if !detail.isEmpty {
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            if isLoading {
                ProgressView()
                    .controlSize(.mini)
            }
        }
    }

    private func badgeColor(for prefix: String) -> Color {
        switch prefix {
        case "A": return .green
        case "M": return .accentColor
        case "D": return .red
        case "R": return .purple
        case "G": return .secondary
        default: return .orange
        }
    }
}
