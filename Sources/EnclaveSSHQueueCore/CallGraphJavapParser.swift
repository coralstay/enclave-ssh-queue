// ---
// title: CallGraphJavapParser
// description: JVM javap -v -p 역어셈블리 출력 파서(invoke* 명령·LineNumberTable 줄 번호 매핑)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] javap -v -p 바이트코드 텍스트 파싱을 파일 탐색·신선도 검증 로직(CallGraphJavaBytecodeProvider)과
//   분리해 파일 길이 400줄 이하와 블록 중첩 깊이 5 이하를 유지한다.
// [동작] 클래스 헤더, 메서드 시그니처, invoke* 명령 주석(Method/InterfaceMethod), LineNumberTable을 파싱한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 Java 바이트코드 테스트로 검증한다.
// [한계] 컴파일 시 디버그 라인 정보(-g)가 생략된 .class 파일에서는 sourceLine이 0으로 보고된다.

import Foundation

internal struct BytecodeCallRecord {
    let callerClass: String
    let callerMethod: String
    let calleeClass: String
    let calleeMethod: String
    let bytecodeOffset: Int
    let sourceLine: Int
}

internal enum CallGraphJavapParser {
    private struct PendingBytecodeInvoke {
        let offset: Int
        let calleeClass: String
        let calleeMethod: String
    }

    internal static func parse(_ output: String) -> [BytecodeCallRecord] {
        var records: [BytecodeCallRecord] = []
        var currentClass = ""
        var currentMethod = "<module>"
        var pendingCalls: [PendingBytecodeInvoke] = []
        var lineByOffset: [(offset: Int, line: Int)] = []
        var isInLineNumberTable = false

        for rawLine in output.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            if let parsedClass = parseClassHeader(trimmed) {
                flushMethodCalls(
                    currentClass: currentClass,
                    currentMethod: currentMethod,
                    pendingCalls: &pendingCalls,
                    lineByOffset: &lineByOffset,
                    into: &records
                )
                currentClass = parsedClass
                currentMethod = "<module>"
                isInLineNumberTable = false
                continue
            }
            if trimmed == "LineNumberTable:" {
                isInLineNumberTable = true
                continue
            }
            if isInLineNumberTable, let entry = parseLineNumberEntry(trimmed) {
                lineByOffset.append(entry)
                continue
            }
            isInLineNumberTable = false

            if line.hasPrefix("  ") && !line.hasPrefix("    "), let methodName = parseMethodSignature(trimmed) {
                flushMethodCalls(
                    currentClass: currentClass,
                    currentMethod: currentMethod,
                    pendingCalls: &pendingCalls,
                    lineByOffset: &lineByOffset,
                    into: &records
                )
                currentMethod = methodName
                continue
            }
            if let invoke = parseInvokeInstruction(trimmed, currentClass: currentClass) {
                pendingCalls.append(invoke)
            }
        }
        flushMethodCalls(
            currentClass: currentClass,
            currentMethod: currentMethod,
            pendingCalls: &pendingCalls,
            lineByOffset: &lineByOffset,
            into: &records
        )
        return records
    }

    private static func flushMethodCalls(
        currentClass: String,
        currentMethod: String,
        pendingCalls: inout [PendingBytecodeInvoke],
        lineByOffset: inout [(offset: Int, line: Int)],
        into records: inout [BytecodeCallRecord]
    ) {
        defer {
            pendingCalls.removeAll()
            lineByOffset.removeAll()
        }
        guard !currentClass.isEmpty && !pendingCalls.isEmpty else { return }
        let sortedLines = lineByOffset.sorted { $0.offset < $1.offset }
        for call in pendingCalls {
            let resolvedLine = resolveSourceLine(forOffset: call.offset, table: sortedLines)
            records.append(
                BytecodeCallRecord(
                    callerClass: currentClass,
                    callerMethod: currentMethod,
                    calleeClass: call.calleeClass,
                    calleeMethod: call.calleeMethod,
                    bytecodeOffset: call.offset,
                    sourceLine: resolvedLine
                )
            )
        }
    }

    private static func parseClassHeader(_ trimmed: String) -> String? {
        let validPrefixes = [
            "public class ", "class ", "public final class ",
            "final class ", "public interface ", "interface ",
        ]
        guard validPrefixes.contains(where: { trimmed.hasPrefix($0) }) else { return nil }
        let tokens = trimmed.split(separator: " ")
        guard let keywordIndex = tokens.firstIndex(where: { $0 == "class" || $0 == "interface" }),
              keywordIndex + 1 < tokens.count
        else { return nil }
        let rawName = String(tokens[keywordIndex + 1])
            .replacingOccurrences(of: "{", with: "")
            .components(separatedBy: "<").first ?? ""
        return rawName.replacingOccurrences(of: ".", with: "/")
    }

    private static func parseMethodSignature(_ trimmed: String) -> String? {
        guard trimmed.contains("(") && trimmed.hasSuffix(";"),
              let openParen = trimmed.firstIndex(of: "(")
        else { return nil }
        let prefix = trimmed[..<openParen].trimmingCharacters(in: .whitespaces)
        guard let lastToken = prefix.split(separator: " ").last else { return nil }
        let name = String(lastToken)
        return name.contains(".") ? nil : name
    }

    private static func parseInvokeInstruction(
        _ trimmed: String,
        currentClass: String
    ) -> PendingBytecodeInvoke? {
        guard let colonIdx = trimmed.firstIndex(of: ":"),
              let offset = Int(trimmed[..<colonIdx].trimmingCharacters(in: .whitespaces)),
              trimmed.contains("invoke"),
              let commentRange = trimmed.range(of: "// ")
        else { return nil }

        let comment = String(trimmed[commentRange.upperBound...]).trimmingCharacters(in: .whitespaces)
        let body: String
        if comment.hasPrefix("Method ") {
            body = String(comment.dropFirst("Method ".count))
        } else if comment.hasPrefix("InterfaceMethod ") {
            body = String(comment.dropFirst("InterfaceMethod ".count))
        } else {
            return nil
        }
        guard let colonDesc = body.firstIndex(of: ":") else { return nil }
        let targetSpec = String(body[..<colonDesc])
        let calleeClass: String
        let calleeMethod: String
        if let dotIndex = targetSpec.lastIndex(of: ".") {
            calleeClass = String(targetSpec[..<dotIndex])
            calleeMethod = String(targetSpec[targetSpec.index(after: dotIndex)...])
        } else {
            calleeClass = currentClass
            calleeMethod = targetSpec
        }
        guard !calleeMethod.hasPrefix("<") else { return nil }
        return PendingBytecodeInvoke(offset: offset, calleeClass: calleeClass, calleeMethod: calleeMethod)
    }

    private static func parseLineNumberEntry(_ trimmed: String) -> (offset: Int, line: Int)? {
        guard trimmed.hasPrefix("line "), let colonIdx = trimmed.firstIndex(of: ":") else { return nil }
        let lineText = trimmed[trimmed.index(trimmed.startIndex, offsetBy: 5)..<colonIdx].trimmingCharacters(in: .whitespaces)
        let offsetText = trimmed[trimmed.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
        guard let line = Int(lineText), let offset = Int(offsetText) else { return nil }
        return (offset, line)
    }

    private static func resolveSourceLine(forOffset offset: Int, table: [(offset: Int, line: Int)]) -> Int {
        var resolved = 0
        for entry in table where entry.offset <= offset {
            resolved = entry.line
        }
        return resolved
    }
}
