// ---
// title: CallGraphJavaBytecodeProvider
// description: JVM javap 바이트코드 상수풀(Methodref/InterfaceMethodref) 기반 의미 호출 그래프 제공자 (Tier 2 SEMANTIC)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] Java 저장소(settlebook 등 10개)에서 동명이인 메서드·인터페이스 구현 호출을
//   javac가 생성한 바이트코드의 클래스 정규화 호출 명령(invoke*)으로 정확히 추적한다.
// [동작] 수정 .java 파일과 신선한 .class 산출물 일치 여부를 검증한 뒤 호스트 javap -v -p 출력으로
//   1~2 depth 호출 간선과 소스 줄 번호를 추출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 Java 바이트코드 테스트로 검증한다.
// [한계] 미컴파일 상태이거나 스테이지 변경 시에는 nil을 반환해 Tier 1 중괄호 AST 제공자로 폴백한다.

import Foundation

public struct JavaBytecodeCallGraphProvider: CallGraphProvider {
    public let providerID = "java-bytecode"
    public let tier: CallGraphAnalysisTier = .semantic

    private static let maxClassFilesToDisassemble = 400
    private static let classOutputRelativeRoots = [
        "build/classes/java/main",
        "build/classes/java/test",
        "target/classes",
        "target/test-classes",
        "out/production",
    ]

    public init() {}

    public func canAnalyze(query: CallGraphQuery, remainingModifiedFiles: Set<String>) -> Bool {
        guard !query.headRef.isEmpty,
              query.headRef != DiffViewerLauncher.stagedHeadSentinel,
              remainingModifiedFiles.contains(where: { $0.lowercased().hasSuffix(".java") }),
              resolveJavapExecutable() != nil
        else { return false }
        return !discoverClassDirectories(repoRoot: query.repoRoot).isEmpty
    }

    public func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult? {
        guard !query.headRef.isEmpty,
              query.headRef != DiffViewerLauncher.stagedHeadSentinel,
              let javapPath = resolveJavapExecutable()
        else { return nil }

        let javaTargets = targetModifiedFiles.filter { $0.lowercased().hasSuffix(".java") }.sorted()
        guard !javaTargets.isEmpty else { return nil }

        let classDirs = discoverClassDirectories(repoRoot: query.repoRoot)
        let classFilesByInternalName = indexClassFiles(in: classDirs)
        guard !classFilesByInternalName.isEmpty else { return nil }

        let internalClassToJavaPath = mapInternalClassesToJavaPaths(blobContentsByPath: query.blobContentsByPath)
        let freshTargets = filterFreshJavaTargets(
            javaTargets: javaTargets,
            repoRoot: query.repoRoot,
            blobContentsByPath: query.blobContentsByPath,
            classFilesByInternalName: classFilesByInternalName
        )
        guard !freshTargets.isEmpty else { return nil }

        let selectedClassFiles = Array(classFilesByInternalName.values.sorted().prefix(Self.maxClassFilesToDisassemble))
        guard let outputData = CallGraphSubprocessRunner.run(
            executablePath: javapPath,
            arguments: ["-v", "-p"] + selectedClassFiles,
            timeoutSeconds: 4.0
        ) else { return nil }

        let callRecords = CallGraphJavapParser.parse(String(decoding: outputData, as: UTF8.self))
        var targetMethodsByInternalClass: [String: (file: String, methods: Set<String>)] = [:]
        var refinedSymbolsByFile: [String: [String]] = [:]
        for (targetFile, internalClass) in freshTargets {
            let symbols = (query.modifiedSymbolsByFile[targetFile] ?? []).filter { BlastRadiusAnalyzer.isUsefulSymbol($0) }
            if !symbols.isEmpty {
                refinedSymbolsByFile[targetFile] = symbols.sorted()
            }
            targetMethodsByInternalClass[internalClass] = (targetFile, Set(symbols))
        }

        let coveredFiles = Set(freshTargets.map(\.file))
        let edges = buildJavaEdges(
            callRecords: callRecords,
            targetMethodsByInternalClass: targetMethodsByInternalClass,
            internalClassToJavaPath: internalClassToJavaPath,
            coveredFiles: coveredFiles,
            maxDepth: query.maxDepth
        )
        return CallGraphProviderResult(
            providerID: providerID,
            tier: .semantic,
            coveredModifiedFiles: coveredFiles,
            refinedSymbolsByFile: refinedSymbolsByFile,
            edges: edges
        )
    }

    private func resolveJavapExecutable() -> String? {
        var candidates = [
            "/opt/homebrew/opt/openjdk/bin/javap",
            "/usr/local/opt/openjdk/bin/javap",
            "/usr/bin/javap",
        ]
        if let pathResolved = DiffViewerLauncher.resolveExecutable(named: "javap") {
            candidates.insert(pathResolved, at: 0)
        }
        return CallGraphSubprocessRunner.resolveFirstExecutable(candidates: candidates)
    }

    private func discoverClassDirectories(repoRoot: String) -> [String] {
        var found = existingClassOutputDirs(under: repoRoot)
        guard let topEntries = try? FileManager.default.contentsOfDirectory(atPath: repoRoot) else {
            return found
        }
        for entry in topEntries where !entry.hasPrefix(".") && entry != "build" && entry != "target" {
            let subPath = URL(fileURLWithPath: repoRoot).appendingPathComponent(entry).path
            var isSubDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: subPath, isDirectory: &isSubDir), isSubDir.boolValue {
                found.append(contentsOf: existingClassOutputDirs(under: subPath))
            }
        }
        return found
    }

    private func existingClassOutputDirs(under basePath: String) -> [String] {
        let fileManager = FileManager.default
        var directories: [String] = []
        for relativeRoot in Self.classOutputRelativeRoots {
            let candidate = URL(fileURLWithPath: basePath).appendingPathComponent(relativeRoot).path
            var isDir: ObjCBool = false
            if fileManager.fileExists(atPath: candidate, isDirectory: &isDir), isDir.boolValue {
                directories.append(candidate)
            }
        }
        return directories
    }

    private func indexClassFiles(in directories: [String]) -> [String: String] {
        let fileManager = FileManager.default
        var classByInternalName: [String: String] = [:]
        for rootDir in directories {
            let canonicalRoot = URL(fileURLWithPath: rootDir).resolvingSymlinksInPath()
            let prefix = canonicalRoot.path.hasSuffix("/") ? canonicalRoot.path : canonicalRoot.path + "/"
            guard let enumerator = fileManager.enumerator(at: canonicalRoot, includingPropertiesForKeys: nil) else { continue }
            for case let fileURL as URL in enumerator where fileURL.pathExtension == "class" {
                let canonicalFile = fileURL.resolvingSymlinksInPath().path
                guard canonicalFile.hasPrefix(prefix) else { continue }
                let relative = String(canonicalFile.dropFirst(prefix.count))
                let internalName = String(relative.dropLast(".class".count))
                if !internalName.contains("$") {
                    classByInternalName[internalName] = canonicalFile
                }
            }
        }
        return classByInternalName
    }

    private func mapInternalClassesToJavaPaths(blobContentsByPath: [String: String]) -> [String: String] {
        var mapping: [String: String] = [:]
        for (relativePath, content) in blobContentsByPath where relativePath.lowercased().hasSuffix(".java") {
            mapping[extractInternalClassName(relativePath: relativePath, content: content)] = relativePath
        }
        return mapping
    }

    private func extractInternalClassName(relativePath: String, content: String) -> String {
        let simpleName = URL(fileURLWithPath: relativePath).deletingPathExtension().lastPathComponent
        for rawLine in content.split(separator: "\n").prefix(30) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("package "), let semiIndex = trimmed.firstIndex(of: ";") else { continue }
            let packageName = String(trimmed[trimmed.index(trimmed.startIndex, offsetBy: 8)..<semiIndex])
                .trimmingCharacters(in: .whitespaces)
                .replacingOccurrences(of: ".", with: "/")
            return packageName.isEmpty ? simpleName : "\(packageName)/\(simpleName)"
        }
        return simpleName
    }

    private func filterFreshJavaTargets(
        javaTargets: [String],
        repoRoot: String,
        blobContentsByPath: [String: String],
        classFilesByInternalName: [String: String]
    ) -> [(file: String, internalClass: String)] {
        let fileManager = FileManager.default
        var fresh: [(file: String, internalClass: String)] = []
        for targetFile in javaTargets {
            guard let expectedBlob = blobContentsByPath[targetFile],
                  let diskData = BlastRadiusAnalyzer.readRegularFileNoFollow(
                      relativePath: targetFile,
                      inside: repoRoot,
                      maxBytes: BlastRadiusAnalyzer.maxFileBytes
                  ),
                  String(decoding: diskData, as: UTF8.self) == expectedBlob
            else { continue }

            let internalClass = extractInternalClassName(relativePath: targetFile, content: expectedBlob)
            guard let classFilePath = classFilesByInternalName[internalClass] else { continue }
            let javaFullPath = URL(fileURLWithPath: repoRoot).appendingPathComponent(targetFile).path
            guard let javaAttrs = try? fileManager.attributesOfItem(atPath: javaFullPath),
                  let classAttrs = try? fileManager.attributesOfItem(atPath: classFilePath),
                  let javaMtime = javaAttrs[.modificationDate] as? Date,
                  let classMtime = classAttrs[.modificationDate] as? Date,
                  classMtime.timeIntervalSince1970 + 2.0 >= javaMtime.timeIntervalSince1970
            else { continue }
            fresh.append((targetFile, internalClass))
        }
        return fresh
    }

    private func buildJavaEdges(
        callRecords: [BytecodeCallRecord],
        targetMethodsByInternalClass: [String: (file: String, methods: Set<String>)],
        internalClassToJavaPath: [String: String],
        coveredFiles: Set<String>,
        maxDepth: Int
    ) -> [CallGraphEdge] {
        var edges: [CallGraphEdge] = []
        var seenEdges: Set<CallGraphEdge> = []
        var depth1CallerMethodsByClass: [String: (file: String, methods: Set<String>)] = [:]

        for record in callRecords {
            guard let target = targetMethodsByInternalClass[record.calleeClass],
                  let callerFile = internalClassToJavaPath[record.callerClass],
                  callerFile != target.file,
                  target.methods.isEmpty || target.methods.contains(record.calleeMethod)
            else { continue }

            appendEdgeIfNew(
                CallGraphEdge(
                    callerFile: callerFile,
                    callerSymbol: record.callerMethod,
                    calleeFile: target.file,
                    calleeSymbol: record.calleeMethod,
                    callLine: record.sourceLine,
                    depth: 1,
                    tier: .semantic
                ),
                seenEdges: &seenEdges,
                into: &edges
            )
            if BlastRadiusAnalyzer.isUsefulSymbol(record.callerMethod) {
                var existing = depth1CallerMethodsByClass[record.callerClass] ?? (callerFile, [])
                existing.methods.insert(record.callerMethod)
                depth1CallerMethodsByClass[record.callerClass] = existing
            }
        }

        if maxDepth >= 2 && !depth1CallerMethodsByClass.isEmpty {
            appendDepth2JavaEdges(
                callRecords: callRecords,
                depth1CallerMethodsByClass: depth1CallerMethodsByClass,
                internalClassToJavaPath: internalClassToJavaPath,
                coveredFiles: coveredFiles,
                seenEdges: &seenEdges,
                into: &edges
            )
        }
        return edges
    }

    private func appendDepth2JavaEdges(
        callRecords: [BytecodeCallRecord],
        depth1CallerMethodsByClass: [String: (file: String, methods: Set<String>)],
        internalClassToJavaPath: [String: String],
        coveredFiles: Set<String>,
        seenEdges: inout Set<CallGraphEdge>,
        into edges: inout [CallGraphEdge]
    ) {
        for record in callRecords {
            guard let target = depth1CallerMethodsByClass[record.calleeClass],
                  target.methods.contains(record.calleeMethod),
                  let callerFile = internalClassToJavaPath[record.callerClass],
                  callerFile != target.file,
                  !coveredFiles.contains(callerFile)
            else { continue }
            appendEdgeIfNew(
                CallGraphEdge(
                    callerFile: callerFile,
                    callerSymbol: record.callerMethod,
                    calleeFile: target.file,
                    calleeSymbol: record.calleeMethod,
                    callLine: record.sourceLine,
                    depth: 2,
                    tier: .semantic
                ),
                seenEdges: &seenEdges,
                into: &edges
            )
        }
    }

    private func appendEdgeIfNew(
        _ edge: CallGraphEdge,
        seenEdges: inout Set<CallGraphEdge>,
        into edges: inout [CallGraphEdge]
    ) {
        if seenEdges.insert(edge).inserted {
            edges.append(edge)
        }
    }
}
