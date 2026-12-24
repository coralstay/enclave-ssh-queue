// ---
// title: CallGraphPythonASTProvider
// description: Python 표준 라이브러리 ast 기반 불변 Git 블롭 호출 그래프 분석 제공자 (Tier 1 AST)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] ~/githubs 저장소의 대다수(41/44개)가 Python 코드를 포함하며, 어휘 매칭은 주석·문자열·
//   동명이인 모듈 함수 오탐과 import-as 별칭 호출 미탐을 일으킨다.
// [동작] 불변 Git 블롭만 JSON으로 python3 표준 ast 분석기에 파이프 전달해 함수 경계·임포트 별칭·
//   1~2 depth caller->callee 간선과 정확한 호출 줄 번호를 추출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 Python AST 테스트로 검증한다.
// [한계] 동적 getattr/eval/exec 호출과 외부 서드파티 패키지 내부 호출은 정적 AST 분석 범위 밖이다.

import Foundation

public struct PythonASTCallGraphProvider: CallGraphProvider {
    public let providerID = "python-ast"
    public let tier: CallGraphAnalysisTier = .ast

    private struct RequestPayload: Encodable {
        let modifiedFiles: [String]
        let modifiedLinesByFile: [String: [Int]]
        let modifiedSymbolsByFile: [String: [String]]
        let renameOldPaths: [String: String]
        let genericStopwords: [String]
        let files: [String: String]
        let maxDepth: Int
    }

    private struct ResponseEdgeDTO: Decodable {
        let callerFile: String
        let callerSymbol: String
        let calleeFile: String
        let calleeSymbol: String
        let callLine: Int
        let depth: Int
    }

    private struct ResponsePayload: Decodable {
        let coveredFiles: [String]
        let refinedSymbolsByFile: [String: [String]]
        let edges: [ResponseEdgeDTO]
    }

    public init() {}

    public func canAnalyze(query: CallGraphQuery, remainingModifiedFiles: Set<String>) -> Bool {
        let hasPythonTarget = remainingModifiedFiles.contains { $0.lowercased().hasSuffix(".py") }
        return hasPythonTarget && resolvePythonExecutable() != nil
    }

    public func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult? {
        guard let pythonPath = resolvePythonExecutable() else { return nil }
        let pythonTargets = targetModifiedFiles.filter { $0.lowercased().hasSuffix(".py") }.sorted()
        guard !pythonTargets.isEmpty else { return nil }

        var pythonBlobs: [String: String] = [:]
        for (path, content) in query.blobContentsByPath where path.lowercased().hasSuffix(".py") {
            pythonBlobs[path] = content
        }
        guard !pythonBlobs.isEmpty else { return nil }

        let payload = RequestPayload(
            modifiedFiles: pythonTargets,
            modifiedLinesByFile: query.modifiedLineNumbersByFile,
            modifiedSymbolsByFile: query.modifiedSymbolsByFile,
            renameOldPaths: query.renameOldPaths,
            genericStopwords: Array(BlastRadiusAnalyzer.genericSymbolStoplist).sorted(),
            files: pythonBlobs,
            maxDepth: query.maxDepth
        )
        guard let requestData = try? JSONEncoder().encode(payload) else { return nil }
        guard let outputData = CallGraphSubprocessRunner.run(
            executablePath: pythonPath,
            arguments: ["-c", Self.analyzerScript],
            stdinData: requestData,
            timeoutSeconds: 6.0
        ) else { return nil }

        guard let response = try? JSONDecoder().decode(ResponsePayload.self, from: outputData) else {
            return nil
        }

        let edges = response.edges.map { dto in
            CallGraphEdge(
                callerFile: dto.callerFile,
                callerSymbol: dto.callerSymbol,
                calleeFile: dto.calleeFile,
                calleeSymbol: dto.calleeSymbol,
                callLine: dto.callLine,
                depth: dto.depth,
                tier: .ast
            )
        }
        return CallGraphProviderResult(
            providerID: providerID,
            tier: .ast,
            coveredModifiedFiles: Set(response.coveredFiles),
            refinedSymbolsByFile: response.refinedSymbolsByFile,
            edges: edges
        )
    }

    private func resolvePythonExecutable() -> String? {
        CallGraphSubprocessRunner.resolveFirstExecutable(candidates: [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ])
    }

    private static let analyzerScript = #"""
import ast, json, sys
from pathlib import PurePosixPath

req = json.loads(sys.stdin.read() or "{}")
mod_files = req.get("modifiedFiles", [])
mod_lines = req.get("modifiedLinesByFile", {})
mod_syms_in = req.get("modifiedSymbolsByFile", {})
renames = req.get("renameOldPaths", {})
generic_stopwords = {s.lower() for s in req.get("genericStopwords", [])}
files = req.get("files", {})
max_depth = max(1, min(int(req.get("maxDepth", 1)), 2))

def mod_info_for(path):
    p = PurePosixPath(path)
    stem = p.stem
    parts = list(p.with_suffix("").parts)
    qualified = set()
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if "." in suffix:
            qualified.add(suffix)
    return {"stem": stem, "qualified": qualified, "full": ".".join(parts)}

def module_matches_target(imp_mod, target_info):
    if not imp_mod:
        return True
    if "." in imp_mod:
        if imp_mod in target_info["qualified"] or imp_mod == target_info["full"]:
            return True
        if target_info["full"] and (
            target_info["full"].endswith("." + imp_mod) or imp_mod.endswith("." + target_info["full"])
        ):
            return True
        return False
    return imp_mod == target_info["stem"]

def parse_file(path, text):
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError:
        return None
    defs = []
    imports = {}
    module_imports = set()
    calls = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imports[local] = (alias.name, None)
                module_imports.add((alias.name, getattr(node, "lineno", 1)))
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                imports[local] = (base, alias.name)
                if base:
                    module_imports.add((base, getattr(node, "lineno", 1)))

    def visit_block(node, enclosing):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = getattr(child, "lineno", 0)
                end = getattr(child, "end_lineno", start)
                defs.append((child.name, start, end))
                visit_block(child, child.name)
            elif isinstance(child, ast.ClassDef):
                start = getattr(child, "lineno", 0)
                end = getattr(child, "end_lineno", start)
                defs.append((child.name, start, end))
                visit_block(child, enclosing)
            else:
                if isinstance(child, ast.Call):
                    fn = child.func
                    lineno = getattr(child, "lineno", 1)
                    if isinstance(fn, ast.Name):
                        calls.append((enclosing, None, fn.id, lineno))
                    elif isinstance(fn, ast.Attribute):
                        recv = fn.value.id if isinstance(fn.value, ast.Name) else None
                        calls.append((enclosing, recv, fn.attr, lineno))
                visit_block(child, enclosing)

    visit_block(tree, "<module>")
    local_defs = {name for name, _, _ in defs}
    return {"defs": defs, "local_defs": local_defs, "imports": imports, "module_imports": module_imports, "calls": calls}

parsed = {}
for path, content in files.items():
    info = parse_file(path, content)
    if info is not None:
        parsed[path] = info

refined_syms = {}
target_syms_by_file = {}
target_mods_by_file = {}
for mf in mod_files:
    syms = set(mod_syms_in.get(mf, []))
    info = parsed.get(mf)
    if info:
        lines = mod_lines.get(mf, [])
        for name, start, end in info["defs"]:
            if any(start <= ln <= end for ln in lines):
                syms.add(name)
    cleaned = sorted(s for s in syms if len(s) >= 4)
    if cleaned:
        refined_syms[mf] = cleaned
    target_syms_by_file[mf] = set(cleaned)
    mod_infos = [mod_info_for(mf)]
    if mf in renames:
        mod_infos.append(mod_info_for(renames[mf]))
    target_mods_by_file[mf] = mod_infos

def any_module_matches(imp_mod, target_infos):
    return any(module_matches_target(imp_mod, info) for info in target_infos)

def matches_target(caller_info, recv, name, target_syms, target_infos, require_explicit_import=False):
    imports = caller_info["imports"]
    if recv is None:
        if name in imports:
            imp_mod, orig_name = imports[name]
            resolved_name = orig_name or name
            if resolved_name in target_syms and any_module_matches(imp_mod, target_infos):
                return resolved_name
            return None
        if require_explicit_import or name in caller_info["local_defs"]:
            return None
        return name if name in target_syms else None
    if recv in imports:
        imp_mod, orig_name = imports[recv]
        effective_mod = f"{imp_mod}.{orig_name}" if (imp_mod and orig_name) else (imp_mod or orig_name or recv)
        if name in target_syms and any_module_matches(effective_mod, target_infos):
            return name
        return None
    if require_explicit_import:
        return None
    return name if name in target_syms else None

edges = []
seen = set()

def emit(cf, cs, tf, ts, ln, depth):
    key = (cf, cs, tf, ts, ln, depth)
    if key not in seen:
        seen.add(key)
        edges.append({
            "callerFile": cf, "callerSymbol": cs,
            "calleeFile": tf, "calleeSymbol": ts,
            "callLine": ln, "depth": depth,
        })

depth1_callers = []
for mf in mod_files:
    ts_set = target_syms_by_file.get(mf, set())
    tm_infos = target_mods_by_file.get(mf, [])
    for cf, cinfo in parsed.items():
        if cf == mf:
            continue
        for enclosing, recv, name, lineno in cinfo["calls"]:
            matched = matches_target(cinfo, recv, name, ts_set, tm_infos)
            if matched:
                emit(cf, enclosing, mf, matched, lineno, 1)
                if enclosing != "<module>":
                    depth1_callers.append((cf, enclosing))
        if mf in renames:
            old_info = [mod_info_for(renames[mf])]
            for imp_mod, lineno in cinfo["module_imports"]:
                if any_module_matches(imp_mod, old_info):
                    emit(cf, "<module>", mf, PurePosixPath(renames[mf]).stem, lineno, 1)

if max_depth >= 2 and depth1_callers:
    by_caller_file = {}
    for cf, csym in depth1_callers:
        by_caller_file.setdefault(cf, set()).add(csym)
    for d1_file, d1_syms in by_caller_file.items():
        d1_infos = [mod_info_for(d1_file)]
        specific_syms = {s for s in d1_syms if s.lower() not in generic_stopwords}
        generic_syms = d1_syms - specific_syms
        for cf, cinfo in parsed.items():
            if cf == d1_file or cf in mod_files:
                continue
            for enclosing, recv, name, lineno in cinfo["calls"]:
                matched = None
                if specific_syms:
                    matched = matches_target(cinfo, recv, name, specific_syms, d1_infos, require_explicit_import=False)
                if matched is None and generic_syms:
                    matched = matches_target(cinfo, recv, name, generic_syms, d1_infos, require_explicit_import=True)
                if matched:
                    emit(cf, enclosing, d1_file, matched, lineno, 2)

covered = [
    mf for mf in mod_files
    if (bool(target_syms_by_file.get(mf)) or bool(mod_lines.get(mf)) or (mf in renames))
]
print(json.dumps({
    "coveredFiles": covered,
    "refinedSymbolsByFile": refined_syms,
    "edges": edges,
}))
"""#
}
