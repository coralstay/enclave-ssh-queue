// ---
// title: CallGraphCommentStripper
// description: 중괄호 계열 언어(Swift·Java·Go·Kotlin·Rust·C/C++) 줄 번호 보존 주석·문자열 제거기
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 중괄호 구문 트리 파서(CallGraphBraceSyntaxASTProvider)가 주석과 문자열 리터럴 내부의
//   의사 호출문을 오탐하지 않도록 줄 번호를 정확히 보존하는 주석·문자열 제거기를 분리한다.
// [동작] UTF-8 바이트 스트림에서 //, 중첩 /* /* */ */, "...", '...', `...`을 공백으로 치환하되 \n은 그대로 유지한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 중첩 주석·문자열 차단 테스트로 검증한다.
// [한계] Swift raw string(#"..."#) 및 Go/Rust 다중 해시 raw string의 특수 구분자는 일반 인용 규칙으로 처리한다.

import Foundation

internal enum CallGraphCommentStripper {
    /// Strips `//`, nested `/* ... */`, `"..."`, `'...'`, and backtick strings while keeping `\n` intact.
    internal static func stripPreservingLines(_ source: String) -> String {
        let bytes = Array(source.utf8)
        let count = bytes.count
        var output: [UInt8] = []
        output.reserveCapacity(count)

        var index = 0
        var blockCommentDepth = 0
        var activeQuote: UInt8 = 0

        while index < count {
            if blockCommentDepth > 0 {
                index = advanceBlockComment(bytes: bytes, index: index, depth: &blockCommentDepth, output: &output)
                continue
            }
            if activeQuote != 0 {
                index = advanceQuotedString(bytes: bytes, index: index, activeQuote: &activeQuote, output: &output)
                continue
            }
            let current = bytes[index]
            let next: UInt8 = (index + 1 < count) ? bytes[index + 1] : 0
            if current == 0x2F && next == 0x2F {
                index += 2
                while index < count && bytes[index] != 0x0A { index += 1 }
            } else if current == 0x2F && next == 0x2A {
                blockCommentDepth = 1
                index += 2
            } else if current == 0x22 || current == 0x27 || current == 0x60 {
                activeQuote = current
                output.append(0x20)
                index += 1
            } else {
                output.append(current)
                index += 1
            }
        }
        return String(decoding: output, as: UTF8.self)
    }

    private static func advanceBlockComment(
        bytes: [UInt8],
        index: Int,
        depth: inout Int,
        output: inout [UInt8]
    ) -> Int {
        let current = bytes[index]
        let next: UInt8 = (index + 1 < bytes.count) ? bytes[index + 1] : 0
        if current == 0x2F && next == 0x2A {
            depth += 1
            return index + 2
        }
        if current == 0x2A && next == 0x2F {
            depth -= 1
            return index + 2
        }
        if current == 0x0A {
            output.append(0x0A)
        }
        return index + 1
    }

    private static func advanceQuotedString(
        bytes: [UInt8],
        index: Int,
        activeQuote: inout UInt8,
        output: inout [UInt8]
    ) -> Int {
        let current = bytes[index]
        let next: UInt8 = (index + 1 < bytes.count) ? bytes[index + 1] : 0
        if current == 0x5C && activeQuote != 0x60 && index + 1 < bytes.count {
            if next == 0x0A { output.append(0x0A) }
            return index + 2
        }
        if current == activeQuote {
            activeQuote = 0
            output.append(0x20)
            return index + 1
        }
        if current == 0x0A {
            output.append(0x0A)
        }
        return index + 1
    }

    /// Extracts ES named import aliases (`import { orig as local }`) from comment/string-stripped source.
    internal static func extractESImportAliases(from strippedSource: String) -> [String: String] {
        var aliasToOriginal: [String: String] = [:]
        for rawLine in strippedSource.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("import "),
                  let openBrace = trimmed.firstIndex(of: "{"),
                  let closeBrace = trimmed.firstIndex(of: "}"),
                  openBrace < closeBrace
            else { continue }
            let inner = trimmed[trimmed.index(after: openBrace)..<closeBrace]
            for rawItem in inner.split(separator: ",") {
                let parts = rawItem.split(separator: " ", omittingEmptySubsequences: true)
                if parts.count == 3 && parts[1] == "as" {
                    aliasToOriginal[String(parts[2])] = String(parts[0])
                }
            }
        }
        return aliasToOriginal
    }
}
