// ---
// title: CallGraphHybridEngineTests
// description: 3계층 하이브리드 호출 그래프(SEMANTIC·AST·LEXICAL) 정밀도·TOCTOU 가드·2-depth 검증 스위트
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] 어휘 근사 매칭이 일으키던 주석·문자열·동명이인 모듈 오탐을 컴파일러 인덱스(Tier 2)와
//   추상 구문 트리(Tier 1)가 실제로 제거하고 1~2 depth 호출자 함수·줄 번호를 정확히 보고하는지 검증한다.
// [동작] Python AST, TypeScript Compiler API, 중괄호 AST, Swift libIndexStore, Java javap,
//   Lexical 폴백 및 커스텀 제공자 티어 우선순위 심(Seam)을 임시 저장소와 실제 인덱스로 테스트한다.
// [확인] make test 실행 시 Swift Testing으로 전 케이스를 자동 실행한다.
// [한계] Java 바이트코드 테스트는 호스트에 javac/javap가 있을 때, Swift IndexStore 테스트는 .build/out이 존재할 때 실행된다.

import EnclaveSSHQueueCore
import Foundation
import Testing

@Suite("Hybrid Call-Graph Blast Radius Engine")
struct CallGraphHybridEngineTests {
    private func makeTempDirectory(_ prefix: String) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func writeFixture(_ root: URL, _ relativePath: String, _ content: String) throws {
        let url = root.appendingPathComponent(relativePath)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try content.write(to: url, atomically: true, encoding: .utf8)
    }

    private func runProcess(_ executable: String, _ arguments: [String], in directory: URL? = nil) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        if let directory {
            process.currentDirectoryURL = directory
        }
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus
    }

    @Test("Python AST eliminates comment/string/unrelated-module false positives, resolves import aliases, and cuts depth 1 vs 2")
    func pythonASTPrecisionAliasAndDepthControl() throws {
        let tempDir = try makeTempDirectory("enclave-py-ast")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        try writeFixture(tempDir, "billing/core.py", """
        def calculate_settlement(amount):
            return amount * 1.15
        """)
        try writeFixture(tempDir, "audit/core.py", """
        def calculate_settlement(amount):
            return amount
        """)
        try writeFixture(tempDir, "docs/comments_only.py", """
        # calculate_settlement(100) should never trigger a caller hit
        TEXT = "calculate_settlement(200)"
        """)
        try writeFixture(tempDir, "audit/audit_runner.py", """
        from audit.core import calculate_settlement

        def run_audit():
            return calculate_settlement(50)
        """)
        try writeFixture(tempDir, "checkout/order_service.py", """
        from billing.core import calculate_settlement as run_settlement

        def process_order(total):
            return run_settlement(total)
        """)
        try writeFixture(tempDir, "api/route_handler.py", """
        from checkout.order_service import process_order

        def handle_checkout():
            return process_order(500)
        """)
        try writeFixture(tempDir, "cli/entry_cli.py", """
        from billing.core import calculate_settlement

        def main():
            return calculate_settlement(10)
        """)
        try writeFixture(tempDir, "cli/real_main_caller.py", """
        from cli import entry_cli

        def invoke_cli():
            return entry_cli.main()
        """)
        try writeFixture(tempDir, "scripts/unrelated_script.py", """
        def main():
            return 42

        if __name__ == "__main__":
            main()
        """)
        try writeFixture(tempDir, "Makefile", "check:\n\tpython3 billing/core.py\n")

        let candidates = [
            "billing/core.py",
            "audit/core.py",
            "docs/comments_only.py",
            "audit/audit_runner.py",
            "checkout/order_service.py",
            "api/route_handler.py",
            "cli/entry_cli.py",
            "cli/real_main_caller.py",
            "scripts/unrelated_script.py",
            "Makefile",
        ]

        let depth1Report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["billing/core.py"],
            modifiedSymbolsByFile: ["billing/core.py": ["calculate_settlement"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["billing/core.py": [2]],
            maxDepth: 1
        )

        #expect(depth1Report.analysisTier == .ast)
        #expect(depth1Report.callGraphProviders.contains("python-ast"))
        #expect(depth1Report.referencingFiles == ["Makefile", "checkout/order_service.py", "cli/entry_cli.py"])
        #expect(!depth1Report.referencingFiles.contains("docs/comments_only.py"))
        #expect(!depth1Report.referencingFiles.contains("audit/audit_runner.py"))
        #expect(!depth1Report.referencingFiles.contains("api/route_handler.py"))
        #expect(!depth1Report.referencingFiles.contains("scripts/unrelated_script.py"))

        let orderRef = try #require(
            depth1Report.impacts.first?.references.first(where: { $0.file == "checkout/order_service.py" })
        )
        #expect(orderRef.analysisTier == .ast)
        #expect(orderRef.matchedSymbols == ["calculate_settlement()"])
        #expect(orderRef.callerSymbols == ["process_order()@L4"])
        #expect(orderRef.callLines == [4])

        let depth2Report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["billing/core.py"],
            modifiedSymbolsByFile: ["billing/core.py": ["calculate_settlement"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["billing/core.py": [2]],
            maxDepth: 2
        )
        #expect(depth2Report.referencingFiles.contains("api/route_handler.py"))
        #expect(depth2Report.referencingFiles.contains("cli/real_main_caller.py"))
        #expect(!depth2Report.referencingFiles.contains("scripts/unrelated_script.py"))
        let routeRef = try #require(
            depth2Report.impacts.first?.references.first(where: { $0.file == "api/route_handler.py" })
        )
        #expect(routeRef.depth == 2)
        #expect(routeRef.callerSymbols == ["handle_checkout()@L4"])
    }

    @Test("TypeScript Compiler API eliminates comment/string noise, resolves aliased imports, and traces arrow callers across 2 depths")
    func typeScriptASTPrecisionAndDepthControl() throws {
        let tempDir = try makeTempDirectory("enclave-ts-ast")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        try writeFixture(tempDir, "src/pricing.ts", """
        export function computePrice(amount: number): number {
          return amount * 1.2;
        }
        """)
        try writeFixture(tempDir, "src/noise.ts", """
        // computePrice(10)
        /* computePrice(20) */
        export const label = "computePrice(30)";
        """)
        try writeFixture(tempDir, "src/quote.ts", """
        import { computePrice as calcPrice } from './pricing';
        export const runQuote = (total: number) => {
          return calcPrice(total);
        };
        """)
        try writeFixture(tempDir, "src/controller.ts", """
        import { runQuote } from './quote';
        export function serveCheckout() {
          return runQuote(100);
        }
        """)

        let candidates = ["src/pricing.ts", "src/noise.ts", "src/quote.ts", "src/controller.ts"]
        let report1 = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["src/pricing.ts"],
            modifiedSymbolsByFile: ["src/pricing.ts": ["computePrice"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["src/pricing.ts": [2]],
            maxDepth: 1
        )
        #expect(report1.analysisTier == .ast)
        #expect(report1.referencingFiles == ["src/quote.ts"])
        #expect(!report1.referencingFiles.contains("src/noise.ts"))
        #expect(!report1.referencingFiles.contains("src/controller.ts"))

        let quoteRef = try #require(report1.impacts.first?.references.first)
        #expect(quoteRef.callerSymbols == ["runQuote()@L3"])

        let report2 = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["src/pricing.ts"],
            modifiedSymbolsByFile: ["src/pricing.ts": ["computePrice"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["src/pricing.ts": [2]],
            maxDepth: 2
        )
        #expect(report2.referencingFiles == ["src/controller.ts", "src/quote.ts"])

        // Also verify zero-dependency pure-Swift BraceSyntaxAST fallback handles TS identically (e.g. bare CI runners without global typescript)
        let braceOnlyEngine = CallGraphEngine(providers: [BraceSyntaxASTCallGraphProvider()])
        let fallbackReport = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["src/pricing.ts"],
            modifiedSymbolsByFile: ["src/pricing.ts": ["computePrice"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["src/pricing.ts": [2]],
            maxDepth: 2,
            callGraphEngine: braceOnlyEngine
        )
        #expect(fallbackReport.analysisTier == .ast)
        #expect(fallbackReport.callGraphProviders == ["brace-syntax-ast"])
        #expect(fallbackReport.referencingFiles == ["src/controller.ts", "src/quote.ts"])
        #expect(!fallbackReport.referencingFiles.contains("src/noise.ts"))
        let fallbackQuoteRef = try #require(
            fallbackReport.impacts.first?.references.first(where: { $0.file == "src/quote.ts" })
        )
        #expect(fallbackQuoteRef.callerSymbols == ["runQuote()@L3"])
    }

    @Test("Brace syntax AST ignores nested comments/strings and extracts Swift/Go caller spans with line numbers")
    func braceSyntaxASTNestedCommentsAndCallerSpans() throws {
        let tempDir = try makeTempDirectory("enclave-brace-ast")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        try writeFixture(tempDir, "Sources/Engine.swift", """
        func verifyLedgerHash(_ value: String) -> Bool {
            return !value.isEmpty
        }
        """)
        try writeFixture(tempDir, "Sources/Ignored.swift", """
        // verifyLedgerHash("line-comment")
        /* outer /* nested */ verifyLedgerHash("block-comment") */
        let text = "verifyLedgerHash(\\"literal\\")"
        """)
        try writeFixture(tempDir, "Sources/Dispatcher.swift", """
        func executeDispatch() -> Bool {
            return verifyLedgerHash("ok")
        }
        """)
        try writeFixture(tempDir, "Sources/Entry.swift", """
        func runPipeline() -> Bool {
            return executeDispatch()
        }
        """)

        let candidates = [
            "Sources/Engine.swift",
            "Sources/Ignored.swift",
            "Sources/Dispatcher.swift",
            "Sources/Entry.swift",
        ]
        let report1 = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["Sources/Engine.swift"],
            modifiedSymbolsByFile: ["Sources/Engine.swift": ["verifyLedgerHash"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["Sources/Engine.swift": [2]],
            maxDepth: 1
        )
        #expect(report1.analysisTier == .ast)
        #expect(report1.callGraphProviders.contains("brace-syntax-ast"))
        #expect(report1.referencingFiles == ["Sources/Dispatcher.swift"])
        #expect(!report1.referencingFiles.contains("Sources/Ignored.swift"))
        let dispatchRef = try #require(report1.impacts.first?.references.first)
        #expect(dispatchRef.callerSymbols == ["executeDispatch()@L2"])

        let report2 = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["Sources/Engine.swift"],
            modifiedSymbolsByFile: ["Sources/Engine.swift": ["verifyLedgerHash"]],
            candidateFiles: candidates,
            modifiedLineNumbersByFile: ["Sources/Engine.swift": [2]],
            maxDepth: 2
        )
        #expect(report2.referencingFiles == ["Sources/Dispatcher.swift", "Sources/Entry.swift"])
    }

    @Test("Swift IndexStore Tier 2 resolves live USR callers and enforces strict TOCTOU staged/tampered fallback")
    func swiftIndexStoreSemanticResolutionAndTOCTOUGuard() throws {
        let packageRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .path
        let targetRelPath = "Sources/EnclaveSSHQueueCore/DiffViewerLauncher.swift"
        let targetDiskURL = URL(fileURLWithPath: packageRoot).appendingPathComponent(targetRelPath)
        guard let targetDiskContent = try? String(contentsOf: targetDiskURL, encoding: .utf8) else {
            return
        }

        let provider = SwiftIndexStoreCallGraphProvider()
        let liveQuery = CallGraphQuery(
            repoRoot: packageRoot,
            headRef: "0123456789abcdef0123456789abcdef01234567",
            modifiedFiles: [targetRelPath],
            modifiedLineNumbersByFile: [targetRelPath: [50]],
            modifiedSymbolsByFile: [targetRelPath: ["launchExternal"]],
            candidateFiles: [targetRelPath],
            blobContentsByPath: [targetRelPath: targetDiskContent],
            maxDepth: 1
        )

        if provider.canAnalyze(query: liveQuery, remainingModifiedFiles: [targetRelPath]),
           let liveResult = provider.analyze(query: liveQuery, targetModifiedFiles: [targetRelPath])
        {
            #expect(liveResult.tier == .semantic)
            #expect(liveResult.providerID == "swift-indexstore")
            #expect(liveResult.coveredModifiedFiles.contains(targetRelPath))
            let hasDiffCaller = liveResult.edges.contains { edge in
                edge.calleeSymbol == "launchExternal"
                    && edge.tier == .semantic
                    && edge.callLine > 0
                    && edge.callerFile.hasSuffix(".swift")
            }
            #expect(hasDiffCaller)
            let refined = liveResult.refinedSymbolsByFile[targetRelPath] ?? []
            #expect(!refined.contains(where: { $0.hasPrefix("getter:") || $0.hasPrefix("setter:") }))
            #expect(!refined.contains("searchDirectories"))
            #expect(!refined.contains("relativePath"))
        }

        // TOCTOU Guard 1: staged changes MUST NEVER use .build compiler index!
        let stagedQuery = CallGraphQuery(
            repoRoot: packageRoot,
            headRef: DiffViewerLauncher.stagedHeadSentinel,
            modifiedFiles: [targetRelPath],
            modifiedSymbolsByFile: [targetRelPath: ["launchExternal"]],
            candidateFiles: [targetRelPath],
            blobContentsByPath: [targetRelPath: targetDiskContent],
            maxDepth: 1
        )
        #expect(provider.canAnalyze(query: stagedQuery, remainingModifiedFiles: [targetRelPath]) == false)
        #expect(provider.analyze(query: stagedQuery, targetModifiedFiles: [targetRelPath]) == nil)

        // TOCTOU Guard 2: working tree bytes != immutable blob MUST return nil!
        let tamperedQuery = CallGraphQuery(
            repoRoot: packageRoot,
            headRef: "0123456789abcdef0123456789abcdef01234567",
            modifiedFiles: [targetRelPath],
            modifiedSymbolsByFile: [targetRelPath: ["launchExternal"]],
            candidateFiles: [targetRelPath],
            blobContentsByPath: [targetRelPath: "// mismatched immutable blob\n"],
            maxDepth: 1
        )
        #expect(provider.analyze(query: tamperedQuery, targetModifiedFiles: [targetRelPath]) == nil)
    }

    @Test("Java bytecode Tier 2 uses javap class qualification to eliminate same-name class false positives")
    func javaBytecodeSemanticClassQualification() throws {
        guard let javacPath = DiffViewerLauncher.resolveExecutable(named: "javac"),
              DiffViewerLauncher.resolveExecutable(named: "javap") != nil
        else { return }

        let tempDir = try makeTempDirectory("enclave-java-bytecode")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        try writeFixture(tempDir, "src/com/demo/TaxEngine.java", """
        package com.demo;
        public class TaxEngine {
            public static int calculateTax(int amount) {
                return amount * 10;
            }
        }
        """)
        try writeFixture(tempDir, "src/com/demo/FakeTax.java", """
        package com.demo;
        public class FakeTax {
            public static int calculateTax(int amount) {
                return amount;
            }
        }
        """)
        try writeFixture(tempDir, "src/com/demo/OrderService.java", """
        package com.demo;
        public class OrderService {
            public int checkoutOrder(int total) {
                return TaxEngine.calculateTax(total);
            }
        }
        """)
        try writeFixture(tempDir, "src/com/demo/UnrelatedService.java", """
        package com.demo;
        public class UnrelatedService {
            public int runFake(int total) {
                return FakeTax.calculateTax(total);
            }
        }
        """)
        try writeFixture(tempDir, "src/com/demo/CommentOnly.java", """
        package com.demo;
        public class CommentOnly {
            // TaxEngine.calculateTax(99)
            public String note() { return "calculateTax(99)"; }
        }
        """)

        let classesDir = tempDir.appendingPathComponent("build/classes/java/main", isDirectory: true)
        try FileManager.default.createDirectory(at: classesDir, withIntermediateDirectories: true)
        let javaFiles = [
            "src/com/demo/TaxEngine.java",
            "src/com/demo/FakeTax.java",
            "src/com/demo/OrderService.java",
            "src/com/demo/UnrelatedService.java",
            "src/com/demo/CommentOnly.java",
        ]
        let javacStatus = try runProcess(
            javacPath,
            ["-g", "-d", classesDir.path] + javaFiles.map { tempDir.appendingPathComponent($0).path }
        )
        #expect(javacStatus == 0)

        let report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "최신 커밋",
            modifiedFiles: ["src/com/demo/TaxEngine.java"],
            modifiedSymbolsByFile: ["src/com/demo/TaxEngine.java": ["calculateTax"]],
            candidateFiles: javaFiles,
            headRef: "abcdef0123456789abcdef0123456789abcdef01",
            maxDepth: 1
        )
        #expect(report.analysisTier == .semantic)
        #expect(report.callGraphProviders.contains("java-bytecode"))
        #expect(report.referencingFiles == ["src/com/demo/OrderService.java"])
        #expect(!report.referencingFiles.contains("src/com/demo/UnrelatedService.java"))
        #expect(!report.referencingFiles.contains("src/com/demo/CommentOnly.java"))
        let orderRef = try #require(report.impacts.first?.references.first)
        #expect(orderRef.analysisTier == .semantic)
        #expect(orderRef.callerSymbols == ["checkoutOrder()@L4"])
    }

    @Test("Unsupported languages fall back to Tier 3 LEXICAL and CallGraphEngine strictly prefers SEMANTIC over AST")
    func lexicalFallbackAndTierPrioritySeam() throws {
        let tempDir = try makeTempDirectory("enclave-lexical-fallback")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        try writeFixture(tempDir, "infra/ledger_vpc.tf", "resource \"aws_vpc\" \"main\" {}\n")
        try writeFixture(tempDir, "infra/deploy.sh", "terraform apply -target=ledger_vpc.tf\n")

        let report = BlastRadiusAnalyzer.computeReferences(
            repoRoot: tempDir.path,
            scopeLabel: "테스트",
            modifiedFiles: ["infra/ledger_vpc.tf"],
            candidateFiles: ["infra/ledger_vpc.tf", "infra/deploy.sh"]
        )
        #expect(report.analysisTier == .lexical)
        #expect(report.callGraphProviders.isEmpty)
        #expect(report.referencingFiles == ["infra/deploy.sh"])

        struct StubProvider: CallGraphProvider {
            let providerID: String
            let tier: CallGraphAnalysisTier
            let callerFile: String
            func canAnalyze(query: CallGraphQuery, remainingModifiedFiles: Set<String>) -> Bool { true }
            func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult? {
                CallGraphProviderResult(
                    providerID: providerID,
                    tier: tier,
                    coveredModifiedFiles: targetModifiedFiles,
                    edges: [
                        CallGraphEdge(
                            callerFile: callerFile,
                            callerSymbol: "runStub",
                            calleeFile: targetModifiedFiles.sorted().first ?? "",
                            calleeSymbol: "targetFn",
                            callLine: 10,
                            depth: 1,
                            tier: tier
                        ),
                    ]
                )
            }
        }

        let engine = CallGraphEngine(providers: [
            StubProvider(providerID: "stub-ast", tier: .ast, callerFile: "ast_caller.swift"),
            StubProvider(providerID: "stub-semantic", tier: .semantic, callerFile: "semantic_caller.swift"),
        ])
        let summary = engine.analyze(
            query: CallGraphQuery(
                repoRoot: tempDir.path,
                headRef: "deadbeef",
                modifiedFiles: ["Target.swift"],
                candidateFiles: ["Target.swift"],
                blobContentsByPath: [:]
            )
        )
        #expect(summary.highestTier == .semantic)
        #expect(summary.providersUsed == ["stub-semantic"])
        #expect(summary.edges.first?.callerFile == "semantic_caller.swift")
    }
}
