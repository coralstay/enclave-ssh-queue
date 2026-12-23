// ---
// title: CallGraphTypeScriptASTProvider
// description: TypeScript Compiler API 기반 불변 Git 블롭 호출 그래프 분석 제공자 (Tier 1 AST)
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-12-23'
// updated_date: '2026-12-23'
// ---
// [왜] TypeScript/JavaScript 저장소(settlebook/frontend, canary-rollout-lab 등 9개)에서
//   주석·문자열 오탐과 import { foo as bar } 별칭·화살표 함수 호출 누락을 컴파일러 파서로 제거한다.
// [동작] 호스트 node와 TypeScript Compiler API(ts.createSourceFile)에 불변 Git 블롭을 파이프 전달해
//   함수·메서드·화살표 함수 범위, ES import 별칭, 1~2 depth caller->callee 간선을 추출한다.
// [확인] Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift의 TypeScript AST 테스트로 검증한다.
// [한계] 호스트에 node와 typescript 모듈이 없을 경우 nil을 반환해 하위 티어로 안전하게 폴백한다.

import Foundation

public struct TypeScriptASTCallGraphProvider: CallGraphProvider {
    public let providerID = "ts-compiler-ast"
    public let tier: CallGraphAnalysisTier = .ast

    private static let supportedExtensions: Set<String> = ["ts", "tsx", "js", "jsx", "mjs", "cjs"]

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
        let hasTSTarget = remainingModifiedFiles.contains { isSupportedFile($0) }
        return hasTSTarget && resolveNodeAndTypeScript(repoRoot: query.repoRoot) != nil
    }

    public func analyze(query: CallGraphQuery, targetModifiedFiles: Set<String>) -> CallGraphProviderResult? {
        guard let runtime = resolveNodeAndTypeScript(repoRoot: query.repoRoot) else { return nil }
        let tsTargets = targetModifiedFiles.filter { isSupportedFile($0) }.sorted()
        guard !tsTargets.isEmpty else { return nil }

        var tsBlobs: [String: String] = [:]
        for (path, content) in query.blobContentsByPath where isSupportedFile(path) {
            tsBlobs[path] = content
        }
        guard !tsBlobs.isEmpty else { return nil }

        let payload = RequestPayload(
            modifiedFiles: tsTargets,
            modifiedLinesByFile: query.modifiedLineNumbersByFile,
            modifiedSymbolsByFile: query.modifiedSymbolsByFile,
            renameOldPaths: query.renameOldPaths,
            genericStopwords: Array(BlastRadiusAnalyzer.genericSymbolStoplist).sorted(),
            files: tsBlobs,
            maxDepth: query.maxDepth
        )
        guard let requestData = try? JSONEncoder().encode(payload) else { return nil }
        guard let outputData = CallGraphSubprocessRunner.run(
            executablePath: runtime.nodePath,
            arguments: ["-e", Self.analyzerScript],
            stdinData: requestData,
            extraEnvironment: ["NODE_PATH": runtime.nodeModulesPath],
            timeoutSeconds: 2.0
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

    private func isSupportedFile(_ path: String) -> Bool {
        Self.supportedExtensions.contains(URL(fileURLWithPath: path).pathExtension.lowercased())
    }

    private func resolveNodeAndTypeScript(repoRoot: String) -> (nodePath: String, nodeModulesPath: String)? {
        var nodeCandidates = [
            "/opt/homebrew/bin/node",
            "/usr/local/bin/node",
            "/usr/bin/node",
        ]
        if let resolvedNode = DiffViewerLauncher.resolveExecutable(named: "node") {
            nodeCandidates.insert(resolvedNode, at: 0)
        }
        guard let nodePath = CallGraphSubprocessRunner.resolveFirstExecutable(candidates: nodeCandidates) else {
            return nil
        }
        let moduleRoots = [
            "\(repoRoot)/node_modules",
            "\(repoRoot)/frontend/node_modules",
            "/opt/homebrew/lib/node_modules",
            "/usr/local/lib/node_modules",
        ]
        for root in moduleRoots {
            let tsEntry = "\(root)/typescript/lib/typescript.js"
            if FileManager.default.fileExists(atPath: tsEntry) {
                return (nodePath, root)
            }
        }
        return nil
    }

    private static let analyzerScript = #"""
const fs = require('fs');
const path = require('path');
const ts = require('typescript');

const raw = fs.readFileSync(0, 'utf8');
const req = JSON.parse(raw || '{}');
const modFiles = req.modifiedFiles || [];
const modLines = req.modifiedLinesByFile || {};
const modSymsIn = req.modifiedSymbolsByFile || {};
const renames = req.renameOldPaths || {};
const genericStopwords = new Set((req.genericStopwords || []).map(s => s.toLowerCase()));
const files = req.files || {};
const maxDepth = Math.max(1, Math.min(Number(req.maxDepth || 1), 2));

function stripExt(p) {
  return p.replace(/\.(tsx|ts|jsx|js|mjs|cjs)$/i, '');
}

function resolveImportPath(fromFile, spec) {
  if (!spec || !spec.startsWith('.')) return spec || '';
  const dir = path.posix.dirname(fromFile);
  return stripExt(path.posix.normalize(path.posix.join(dir, spec)));
}

function collectImportBindings(node, filePath, imports) {
  if (!ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)) return false;
  const resolvedMod = resolveImportPath(filePath, node.moduleSpecifier.text);
  const clause = node.importClause;
  if (!clause) return true;
  if (clause.name) imports.set(clause.name.text, { mod: resolvedMod, orig: clause.name.text });
  const nb = clause.namedBindings;
  if (nb && ts.isNamedImports(nb)) {
    for (const el of nb.elements) {
      const orig = el.propertyName ? el.propertyName.text : el.name.text;
      imports.set(el.name.text, { mod: resolvedMod, orig });
    }
  } else if (nb && ts.isNamespaceImport(nb)) {
    imports.set(nb.name.text, { mod: resolvedMod, orig: '*' });
  }
  return true;
}

function recordCallSite(node, sf, enclosing, calls) {
  if (!ts.isCallExpression(node)) return;
  const expr = node.expression;
  const callLine = sf.getLineAndCharacterOfPosition(expr.getStart(sf)).line + 1;
  if (ts.isIdentifier(expr)) {
    calls.push({ enclosing, recv: null, name: expr.text, callLine });
  } else if (ts.isPropertyAccessExpression(expr)) {
    const recv = ts.isIdentifier(expr.expression) ? expr.expression.text : null;
    calls.push({ enclosing, recv, name: expr.name.text, callLine });
  }
}

function parseSource(filePath, text) {
  const kind = filePath.endsWith('.tsx') ? ts.ScriptKind.TSX
    : filePath.endsWith('.jsx') ? ts.ScriptKind.JSX
    : filePath.endsWith('.js') || filePath.endsWith('.mjs') || filePath.endsWith('.cjs') ? ts.ScriptKind.JS
    : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true, kind);
  const defs = [];
  const imports = new Map();
  const calls = [];
  const lineOf = pos => sf.getLineAndCharacterOfPosition(pos).line + 1;

  function visit(node, enclosing) {
    if (collectImportBindings(node, filePath, imports)) return;
    let nextEnclosing = enclosing;
    if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name && ts.isIdentifier(node.name)) {
      nextEnclosing = node.name.text;
      defs.push({ name: nextEnclosing, start: lineOf(node.getStart(sf)), end: lineOf(node.end) });
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer
               && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      nextEnclosing = node.name.text;
      defs.push({ name: nextEnclosing, start: lineOf(node.getStart(sf)), end: lineOf(node.end) });
    }
    recordCallSite(node, sf, enclosing, calls);
    ts.forEachChild(node, child => visit(child, nextEnclosing));
  }

  visit(sf, '<module>');
  const localDefs = new Set(defs.map(d => d.name));
  return { defs, localDefs, imports, calls };
}

const parsed = {};
for (const [fp, content] of Object.entries(files)) {
  parsed[fp] = parseSource(fp, content);
}

const refinedSyms = {};
const targetSymsByFile = {};
const targetModPaths = {};
for (const mf of modFiles) {
  const syms = new Set(modSymsIn[mf] || []);
  const info = parsed[mf];
  if (info) {
    const lines = modLines[mf] || [];
    for (const d of info.defs) {
      if (lines.some(ln => ln >= d.start && ln <= d.end)) syms.add(d.name);
    }
  }
  const cleaned = Array.from(syms).filter(s => s.length >= 4).sort();
  if (cleaned.length) refinedSyms[mf] = cleaned;
  targetSymsByFile[mf] = new Set(cleaned);
  targetModPaths[mf] = makeTargetPaths(mf, renames[mf]);
}

function modMatches(impMod, targetPaths) {
  if (!impMod) return true;
  if (impMod.includes('/')) return targetPaths.full.has(impMod);
  return targetPaths.base.has(impMod);
}

function makeTargetPaths(filePath, renameOld) {
  const full = new Set([stripExt(filePath)]);
  const base = new Set([path.posix.basename(stripExt(filePath))]);
  if (renameOld) {
    full.add(stripExt(renameOld));
    base.add(path.posix.basename(stripExt(renameOld)));
  }
  return { full, base };
}

function matchCall(cinfo, call, targetSyms, targetPaths, requireExplicitImport) {
  if (!call.recv) {
    if (cinfo.imports.has(call.name)) {
      const imp = cinfo.imports.get(call.name);
      if (targetSyms.has(imp.orig) && modMatches(imp.mod, targetPaths)) return imp.orig;
      return null;
    }
    if (requireExplicitImport || cinfo.localDefs.has(call.name)) return null;
    return targetSyms.has(call.name) ? call.name : null;
  }
  if (cinfo.imports.has(call.recv)) {
    const imp = cinfo.imports.get(call.recv);
    if (targetSyms.has(call.name) && modMatches(imp.mod, targetPaths)) return call.name;
    return null;
  }
  if (requireExplicitImport) return null;
  return targetSyms.has(call.name) ? call.name : null;
}

const edges = [];
const seen = new Set();
function emit(cf, cs, tf, tsName, ln, depth) {
  const key = `${cf}|${cs}|${tf}|${tsName}|${ln}|${depth}`;
  if (seen.has(key)) return;
  seen.add(key);
  edges.push({ callerFile: cf, callerSymbol: cs, calleeFile: tf, calleeSymbol: tsName, callLine: ln, depth });
}

function scanCallerFile(cf, cinfo, targetFile, specificSyms, genericSyms, targetPaths, depth, callerCollector) {
  for (const call of cinfo.calls) {
    let matched = specificSyms.size > 0 ? matchCall(cinfo, call, specificSyms, targetPaths, false) : null;
    if (!matched && genericSyms.size > 0) matched = matchCall(cinfo, call, genericSyms, targetPaths, true);
    if (!matched) continue;
    emit(cf, call.enclosing, targetFile, matched, call.callLine, depth);
    if (callerCollector && call.enclosing !== '<module>') {
      if (!callerCollector.has(cf)) callerCollector.set(cf, new Set());
      callerCollector.get(cf).add(call.enclosing);
    }
  }
}

const depth1Callers = new Map();
for (const mf of modFiles) {
  const tsSet = targetSymsByFile[mf] || new Set();
  const tpSet = targetModPaths[mf] || makeTargetPaths(mf, renames[mf]);
  for (const [cf, cinfo] of Object.entries(parsed)) {
    if (cf !== mf) scanCallerFile(cf, cinfo, mf, tsSet, new Set(), tpSet, 1, depth1Callers);
  }
}

if (maxDepth >= 2 && depth1Callers.size > 0) {
  for (const [d1File, d1Syms] of depth1Callers.entries()) {
    const d1Paths = makeTargetPaths(d1File, null);
    const specificSyms = new Set(Array.from(d1Syms).filter(s => !genericStopwords.has(s.toLowerCase())));
    const genericSyms = new Set(Array.from(d1Syms).filter(s => genericStopwords.has(s.toLowerCase())));
    for (const [cf, cinfo] of Object.entries(parsed)) {
      if (cf !== d1File && !modFiles.includes(cf)) scanCallerFile(cf, cinfo, d1File, specificSyms, genericSyms, d1Paths, 2, null);
    }
  }
}

const coveredFiles = modFiles.filter(mf =>
  (targetSymsByFile[mf] && targetSymsByFile[mf].size > 0)
  || (modLines[mf] && modLines[mf].length > 0)
  || Boolean(renames[mf])
);

console.log(JSON.stringify({
  coveredFiles,
  refinedSymbolsByFile: refinedSyms,
  edges,
}));
"""#
}
