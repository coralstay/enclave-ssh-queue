// ---
// title: CallGraphBraceSyntaxASTProvider
// description: 주석·문자열 제거 중괄호 구문 트리 기반 다언어(Swift·Java·Go·Kotlin·Rust·C/C++) 호출 그래프 제공자 (Tier 1 AST)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 미빌드 상태·스테이지 변경 또는 단위 테스트 임시 저장소처럼 컴파일러 인덱스가 없을 때도
//   Swift·Java·Go·Kotlin·Rust·C/C++에서 주석·문자열 오탐 없이 호출자 함수와 줄 번호를 즉시 추출해야 한다.
// [동작] 라인 번호를 보존한 채 주석(//, /* */)과 문자열 리터럴을 제거하고 중괄호 스코프로 함수 경계와
//   실제 호출식(callee() 및 receiver.callee())을 추출해 1~2 depth 호출 그래프를 구축한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 주석/문자열 차단·2-depth 테스트로 검증한다.
// [한계] 구문 수준 분석(Tier 1 AST)이므로 동일 이름 메서드의 정적 타입·오버로드 구분은 Tier 2 컴파일러 인덱스에 위임한다.

import Foundation

public struct BraceSyntaxASTCallGraphProvider: CallGraphProvider {
    public let providerID = "brace-syntax-ast"
    public let tier: CallGraphAnalysisTier = .ast

    private static let supportedExtensions: Set<String> = [
        "swift", "java", "go", "kt", "kts", "rs", "c", "cc", "cpp", "cxx", "h", "hpp",
        "ts", "tsx", "js", "jsx", "mjs", "cjs",
    ]

    private static let callKeywordBlacklist: Set<String> = [
        "if", "for", "while", "switch", "guard", "catch", "return", "sizeof", "typeof",
        "func", "fn", "fun", "class", "struct", "enum", "actor", "protocol", "interface",
        "init", "deinit", "super", "self", "print", "assert", "expect", "require",
    ]

    private struct FunctionSpan {
        let name: String
        let startLine: Int
        let endLine: Int
    }

    private struct SyntaxCallSite {
        let callerSymbol: String
        let calleeSymbol: String
        let callLine: Int
    }

    private struct ParsedSyntaxFile {
        let functions: [FunctionSpan]
        let callSites: [SyntaxCallSite]
    }

    public init() {}

    public func canAnalyze(query: CallGraphQuery, remainingModifiedFiles: Set<String>) -> Bool {
        remainingModifiedFiles.contains { isSupportedFile($0) }
    }

    public func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult? {
        let braceTargets = targetModifiedFiles.filter { isSupportedFile($0) }.sorted()
        guard !braceTargets.isEmpty else { return nil }

        var parsedByPath: [String: ParsedSyntaxFile] = [:]
        for (path, content) in query.blobContentsByPath where isSupportedFile(path) {
            parsedByPath[path] = parseBraceFile(content: content)
        }

        var refinedSymbolsByFile: [String: [String]] = [:]
        var targetSymbolsByFile: [String: Set<String>] = [:]
        for modifiedFile in braceTargets {
            let sortedSymbols = resolveTargetSymbols(
                for: modifiedFile,
                parsed: parsedByPath[modifiedFile],
                query: query
            )
            if !sortedSymbols.isEmpty {
                refinedSymbolsByFile[modifiedFile] = sortedSymbols
            }
            targetSymbolsByFile[modifiedFile] = Set(sortedSymbols)
        }

        let coveredFiles = Set(braceTargets.filter { modifiedFile in
            !(targetSymbolsByFile[modifiedFile] ?? []).isEmpty
                || !(query.modifiedLineNumbersByFile[modifiedFile] ?? []).isEmpty
        })
        guard !coveredFiles.isEmpty else { return nil }

        let edges = buildCallGraphEdges(
            braceTargets: Array(coveredFiles).sorted(),
            parsedByPath: parsedByPath,
            targetSymbolsByFile: targetSymbolsByFile,
            maxDepth: query.maxDepth
        )
        return CallGraphProviderResult(
            providerID: providerID,
            tier: .ast,
            coveredModifiedFiles: coveredFiles,
            refinedSymbolsByFile: refinedSymbolsByFile,
            edges: edges
        )
    }

    private func isSupportedFile(_ path: String) -> Bool {
        Self.supportedExtensions.contains(URL(fileURLWithPath: path).pathExtension.lowercased())
    }

    private func resolveTargetSymbols(
        for modifiedFile: String,
        parsed: ParsedSyntaxFile?,
        query: CallGraphQuery
    ) -> [String] {
        var symbols = Set(query.modifiedSymbolsByFile[modifiedFile] ?? [])
        if let parsed {
            let changedLines = query.modifiedLineNumbersByFile[modifiedFile] ?? []
            for span in parsed.functions where isSpanModified(span, changedLines: changedLines) {
                symbols.insert(span.name)
            }
        }
        return symbols.filter { BlastRadiusAnalyzer.isUsefulSymbol($0) }.sorted()
    }

    private func isSpanModified(_ span: FunctionSpan, changedLines: [Int]) -> Bool {
        guard BlastRadiusAnalyzer.isUsefulSymbol(span.name) else { return false }
        return changedLines.contains { $0 >= span.startLine && $0 <= span.endLine }
    }

    private func buildCallGraphEdges(
        braceTargets: [String],
        parsedByPath: [String: ParsedSyntaxFile],
        targetSymbolsByFile: [String: Set<String>],
        maxDepth: Int
    ) -> [CallGraphEdge] {
        var edges: [CallGraphEdge] = []
        var seenEdges: Set<CallGraphEdge> = []
        var depth1CallersByFile: [String: Set<String>] = [:]

        for modifiedFile in braceTargets {
            let targetSymbols = targetSymbolsByFile[modifiedFile] ?? []
            guard !targetSymbols.isEmpty else { continue }
            collectDepth1Edges(
                modifiedFile: modifiedFile,
                targetSymbols: targetSymbols,
                parsedByPath: parsedByPath,
                seenEdges: &seenEdges,
                into: &edges,
                depth1CallersByFile: &depth1CallersByFile
            )
        }

        if maxDepth >= 2 {
            appendDepth2Edges(
                depth1CallersByFile: depth1CallersByFile,
                excludedFiles: Set(braceTargets),
                parsedByPath: parsedByPath,
                seenEdges: &seenEdges,
                into: &edges
            )
        }
        return edges
    }

    private func collectDepth1Edges(
        modifiedFile: String,
        targetSymbols: Set<String>,
        parsedByPath: [String: ParsedSyntaxFile],
        seenEdges: inout Set<CallGraphEdge>,
        into edges: inout [CallGraphEdge],
        depth1CallersByFile: inout [String: Set<String>]
    ) {
        for (candidateFile, parsed) in parsedByPath where candidateFile != modifiedFile {
            for site in parsed.callSites where targetSymbols.contains(site.calleeSymbol) {
                let edge = CallGraphEdge(
                    callerFile: candidateFile,
                    callerSymbol: site.callerSymbol,
                    calleeFile: modifiedFile,
                    calleeSymbol: site.calleeSymbol,
                    callLine: site.callLine,
                    depth: 1,
                    tier: .ast
                )
                if seenEdges.insert(edge).inserted {
                    edges.append(edge)
                }
                if site.callerSymbol != "<module>" {
                    depth1CallersByFile[candidateFile, default: []].insert(site.callerSymbol)
                }
            }
        }
    }

    private func appendDepth2Edges(
        depth1CallersByFile: [String: Set<String>],
        excludedFiles: Set<String>,
        parsedByPath: [String: ParsedSyntaxFile],
        seenEdges: inout Set<CallGraphEdge>,
        into edges: inout [CallGraphEdge]
    ) {
        for (depth1File, callerSymbols) in depth1CallersByFile {
            collectDepth2Edges(
                depth1File: depth1File,
                callerSymbols: callerSymbols,
                excludedFiles: excludedFiles,
                parsedByPath: parsedByPath,
                seenEdges: &seenEdges,
                into: &edges
            )
        }
    }

    private func collectDepth2Edges(
        depth1File: String,
        callerSymbols: Set<String>,
        excludedFiles: Set<String>,
        parsedByPath: [String: ParsedSyntaxFile],
        seenEdges: inout Set<CallGraphEdge>,
        into edges: inout [CallGraphEdge]
    ) {
        for (candidateFile, parsed) in parsedByPath where candidateFile != depth1File && !excludedFiles.contains(candidateFile) {
            for site in parsed.callSites where callerSymbols.contains(site.calleeSymbol) {
                let edge = CallGraphEdge(
                    callerFile: candidateFile,
                    callerSymbol: site.callerSymbol,
                    calleeFile: depth1File,
                    calleeSymbol: site.calleeSymbol,
                    callLine: site.callLine,
                    depth: 2,
                    tier: .ast
                )
                if seenEdges.insert(edge).inserted {
                    edges.append(edge)
                }
            }
        }
    }

    private func parseBraceFile(content: String) -> ParsedSyntaxFile {
        let stripped = CallGraphCommentStripper.stripPreservingLines(content)
        let importAliases = CallGraphCommentStripper.extractESImportAliases(from: stripped)
        let lines = stripped.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)

        var functions: [FunctionSpan] = []
        var callSites: [SyntaxCallSite] = []
        var activeFunctions: [(name: String, startLine: Int, openDepth: Int)] = []
        var pendingFunction: (name: String, startLine: Int)?
        var braceDepth = 0

        for (index, line) in lines.enumerated() {
            let lineNumber = index + 1
            let declaredSymbol = BlastRadiusAnalyzer.extractDeclarationSymbol(from: line)
            let isDeclarationLine = declaredSymbol != nil && isFunctionDeclarationLine(line)

            let openCount = line.filter { $0 == "{" }.count
            let closeCount = line.filter { $0 == "}" }.count

            if isDeclarationLine, let symbol = declaredSymbol {
                if openCount == 0, let arrowRange = line.range(of: "=>") {
                    functions.append(FunctionSpan(name: symbol, startLine: lineNumber, endLine: lineNumber))
                    let expressionBody = String(line[arrowRange.upperBound...])
                    appendCallSites(from: expressionBody, caller: symbol, lineNumber: lineNumber, aliases: importAliases, into: &callSites)
                } else {
                    pendingFunction = (symbol, lineNumber)
                }
            }

            if let pending = pendingFunction, openCount > 0 {
                activeFunctions.append((pending.name, pending.startLine, braceDepth + 1))
                pendingFunction = nil
            }

            let enclosingCaller = activeFunctions.last?.name ?? "<module>"
            if !isDeclarationLine {
                appendCallSites(from: line, caller: enclosingCaller, lineNumber: lineNumber, aliases: importAliases, into: &callSites)
            }

            braceDepth = max(0, braceDepth + openCount - closeCount)
            closeFinishedFunctions(braceDepth: braceDepth, lineNumber: lineNumber, activeFunctions: &activeFunctions, into: &functions)
        }

        for remaining in activeFunctions {
            functions.append(FunctionSpan(name: remaining.name, startLine: remaining.startLine, endLine: lines.count))
        }
        return ParsedSyntaxFile(functions: functions, callSites: callSites)
    }

    private func appendCallSites(
        from line: String,
        caller: String,
        lineNumber: Int,
        aliases: [String: String],
        into callSites: inout [SyntaxCallSite]
    ) {
        for rawCallee in extractCallIdentifiers(from: line) {
            let resolvedCallee = aliases[rawCallee] ?? rawCallee
            callSites.append(SyntaxCallSite(callerSymbol: caller, calleeSymbol: resolvedCallee, callLine: lineNumber))
        }
    }

    private func closeFinishedFunctions(
        braceDepth: Int,
        lineNumber: Int,
        activeFunctions: inout [(name: String, startLine: Int, openDepth: Int)],
        into functions: inout [FunctionSpan]
    ) {
        while let top = activeFunctions.last, braceDepth < top.openDepth {
            functions.append(FunctionSpan(name: top.name, startLine: top.startLine, endLine: lineNumber))
            activeFunctions.removeLast()
        }
    }

    private func isFunctionDeclarationLine(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.contains("func ")
            || trimmed.contains("function ")
            || trimmed.contains("fn ")
            || trimmed.contains("fun ")
            || trimmed.contains("=>")
        {
            return true
        }
        let typeKeywords = ["class ", "struct ", "enum ", "actor ", "protocol ", "interface ", "trait "]
        if typeKeywords.contains(where: { trimmed.contains($0) }) {
            return false
        }
        let modifiers = ["public ", "private ", "protected ", "internal ", "static ", "final ", "override "]
        return modifiers.contains(where: { trimmed.hasPrefix($0) }) && trimmed.contains("(")
    }

    private func extractCallIdentifiers(from strippedLine: String) -> [String] {
        let bytes = Array(strippedLine.utf8)
        let count = bytes.count
        var result: [String] = []
        var index = 0

        while index < count {
            if !isIdentifierByte(bytes[index]) {
                index += 1
                continue
            }
            let start = index
            index += 1
            while index < count && isIdentifierByte(bytes[index]) {
                index += 1
            }
            var lookahead = index
            while lookahead < count && (bytes[lookahead] == 0x20 || bytes[lookahead] == 0x09) {
                lookahead += 1
            }
            guard lookahead < count, bytes[lookahead] == 0x28 else { continue }
            let identifier = String(decoding: bytes[start..<index], as: UTF8.self)
            if identifier.count >= 4,
               !Self.callKeywordBlacklist.contains(identifier.lowercased()),
               BlastRadiusAnalyzer.isUsefulSymbol(identifier)
            {
                result.append(identifier)
            }
        }
        return result
    }

    private func isIdentifierByte(_ byte: UInt8) -> Bool {
        (byte >= 0x41 && byte <= 0x5A)
            || (byte >= 0x61 && byte <= 0x7A)
            || (byte >= 0x30 && byte <= 0x39)
            || byte == 0x5F
    }
}
