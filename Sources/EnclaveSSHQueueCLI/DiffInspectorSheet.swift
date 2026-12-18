// ---
// title: DiffInspectorSheet
// description: 아웃박스 파일 클릭 시 불변 Git Diff·1-depth 참조 문맥을 즉시 표시하고 VS Code·iTerm2+Neovim으로 1클릭 확장하는 읽기 전용 시트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-18'
// updated_date: '2026-12-18'
// ---
// [왜] 승인 창에서 수정 파일이나 1-depth 참조 파일을 눌렀을 때 창 포커스를 잃지 않고 0.05초 안에
//   불변 커밋 Diff(+/- 색상 강조)를 확인하고, 더 크게 보고 싶을 때만 VS Code나 iTerm2+Neovim으로 바로 넘겨야 한다.
// [동작] DiffPreviewPayload의 unified diff 또는 참조 파일 본문을 줄 단위로 색상 렌더링하고,
//   상단에 VS Code Diff · iTerm2+nvim · 경로 복사 · 닫기 액션을 제공한다.
// [확인] swift build 컴파일 및 호스트 macOS 메뉴바 팝오버에서 파일 클릭·외부 뷰어 전환으로 검증한다.
// [한계] macOS 14 이상 SwiftUI 시트 레이아웃 전용이며 내장 미리보기는 파일당 최대 160KB까지 렌더링한다.

import EnclaveSSHQueueCore
import SwiftUI

struct DiffInspectorSheet: View {
    let payload: DiffPreviewPayload
    let onLaunchExternal: (FileViewerMode) -> Void
    let onCopyPath: () -> Void
    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            if let err = payload.errorMessage, !err.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.title2)
                        .foregroundStyle(.orange)
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                diffBodyView
            }
        }
        .frame(width: 720, height: 540)
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(payload.isReferenceOnly ? "1-depth 참조" : "불변 Diff")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(payload.isReferenceOnly ? .orange : .accentColor)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(
                        Capsule().fill(
                            (payload.isReferenceOnly ? Color.orange : Color.accentColor).opacity(0.15)
                        )
                    )
                Text(payload.relativePath)
                    .font(.caption.monospaced().weight(.semibold))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                if !payload.isReferenceOnly {
                    HStack(spacing: 4) {
                        Text("+\(payload.addedLines)")
                            .font(.caption2.monospacedDigit().weight(.semibold))
                            .foregroundStyle(.green)
                        Text("-\(payload.deletedLines)")
                            .font(.caption2.monospacedDigit().weight(.semibold))
                            .foregroundStyle(.red)
                    }
                } else if !payload.matchedLineNumbers.isEmpty {
                    Text("매칭 줄: \(payload.matchedLineNumbers.prefix(6).map(String.init).joined(separator: ", "))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.orange)
                }
            }

            HStack(spacing: 6) {
                let rangeText = payload.headRef == DiffViewerLauncher.stagedHeadSentinel
                    ? "HEAD ↔ STAGED (읽기 전용 불변 스냅샷)"
                    : "\(payload.baseRef.isEmpty ? "ROOT" : payload.baseRef)..\(payload.headRef.isEmpty ? "HEAD" : payload.headRef) (읽기 전용 불변 스냅샷)"
                Text(rangeText)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button {
                    onLaunchExternal(.vscode)
                } label: {
                    Label("VS Code", systemImage: "chevron.left.forwardslash.chevron.right")
                        .font(.caption2)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    onLaunchExternal(.itermNvim)
                } label: {
                    Label("iTerm2 + nvim", systemImage: "terminal")
                        .font(.caption2)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    onCopyPath()
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.caption2)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("파일 절대 경로 복사")

                Button("닫기") {
                    onClose()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(12)
    }

    private var diffBodyView: some View {
        let lines = payload.diffText.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let matchedSet = Set(payload.matchedLineNumbers)

        return ScrollView([.vertical, .horizontal]) {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(Array(lines.enumerated()), id: \.offset) { idx, line in
                    let oneBased = idx + 1
                    HStack(alignment: .top, spacing: 8) {
                        Text(String(format: "%4d", oneBased))
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.tertiary)
                            .frame(width: 36, alignment: .trailing)
                        Text(line.isEmpty ? " " : line)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(lineForeground(line, lineNo: oneBased, matchedSet: matchedSet))
                            .textSelection(.enabled)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 1)
                    .background(lineBackground(line, lineNo: oneBased, matchedSet: matchedSet))
                }
            }
            .padding(.vertical, 6)
        }
        .background(Color(nsColor: .textBackgroundColor))
    }

    private func lineForeground(_ line: String, lineNo: Int, matchedSet: Set<Int>) -> Color {
        if payload.isReferenceOnly {
            return matchedSet.contains(lineNo) ? .orange : .primary
        }
        if line.hasPrefix("@@") { return .cyan }
        if line.hasPrefix("+") && !line.hasPrefix("+++") { return .green }
        if line.hasPrefix("-") && !line.hasPrefix("---") { return .red }
        if line.hasPrefix("diff ") || line.hasPrefix("index ") || line.hasPrefix("---") || line.hasPrefix("+++") {
            return .secondary
        }
        return .primary
    }

    private func lineBackground(_ line: String, lineNo: Int, matchedSet: Set<Int>) -> Color {
        if payload.isReferenceOnly {
            return matchedSet.contains(lineNo) ? Color.orange.opacity(0.14) : .clear
        }
        if line.hasPrefix("@@") { return Color.cyan.opacity(0.10) }
        if line.hasPrefix("+") && !line.hasPrefix("+++") { return Color.green.opacity(0.11) }
        if line.hasPrefix("-") && !line.hasPrefix("---") { return Color.red.opacity(0.11) }
        return .clear
    }
}
