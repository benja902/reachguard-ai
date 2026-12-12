import ts from 'typescript';
import path from 'node:path';
import type { AstExposureReport, CallSiteEvidence, ExposureVerdict, RepoFile } from './types';

const UNTRUSTED_IDENTIFIERS = [
  'req.body',
  'req.query',
  'req.params',
  'req.headers',
  'request.json',
  'request.formData',
  'searchParams',
  'formData',
  'process.argv',
  'webhookPayload',
  'rawInput',
  'userInput',
  'untrusted',
  'event.body',
  'ctx.request',
];

function isTestFilePath(filePath: string): boolean {
  return /(?:^|\/)(?:__tests__|tests?|spec|e2e)\/|\.(?:test|spec|config)\.[cm]?[jt]sx?$/i.test(
    filePath.replace(/\\/g, '/')
  );
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

function resolveRelativeImport(fromFile: string, specifier: string, allPaths: Set<string>): string | null {
  if (!specifier.startsWith('.')) return null;
  const baseDir = path.posix.dirname(normalizePosix(fromFile));
  const joined = path.posix.normalize(path.posix.join(baseDir, specifier));
  const candidates = [
    joined,
    `${joined}.ts`,
    `${joined}.tsx`,
    `${joined}.js`,
    `${joined}.mjs`,
    `${joined}/index.ts`,
    `${joined}/index.tsx`,
    `${joined}/index.js`,
  ];
  for (const c of candidates) {
    const norm = normalizePosix(c);
    if (allPaths.has(norm)) return norm;
  }
  return null;
}

/**
 * Naive V1 regex-only check (reproduces the classic shallow single-pass bug:
 * misses barrel `export * from` re-exports, misses dynamic require, and ignores taint vs constants).
 */
export function runNaiveV1RegexScan(packageName: string, files: RepoFile[]): {
  matchedFiles: string[];
  snippets: string[];
} {
  // V1 bug: shallow entrypoint-only check inspects route/API/server entry files for direct literal imports,
  // missing 2-hop barrel `export * from` re-exports in internal modules (`lib/`, `auth/`, `storage/`, etc.)
  const entryFiles = files.filter(
    (f) =>
      /(?:^|\/)(?:routes?|api|controllers?|server|pages)\/|(?:^|\/)(?:index|app|server|main|handler|runner)\.[cm]?[jt]sx?$/i.test(
        f.path.replace(/\\/g, '/')
      ) &&
      !/(?:^|\/)(?:lib|internal|auth|routing|storage|realtime)\//i.test(
        f.path.replace(/\\/g, '/')
      )
  );
  const scanPool = entryFiles.length > 0 ? entryFiles : files.slice(0, 1);
  const escaped = packageName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const directImportRegex = new RegExp(`from\\s+['"]${escaped}['"]|require\\(\\s*['"]${escaped}['"]\\s*\\)`);

  const matchedFiles: string[] = [];
  const snippets: string[] = [];
  for (const file of scanPool) {
    if (directImportRegex.test(file.content)) {
      matchedFiles.push(file.path);
      const lines = file.content.split(/\r?\n/);
      const idx = lines.findIndex((l) => directImportRegex.test(l));
      if (idx >= 0) {
        snippets.push(`${file.path}:${idx + 1}: ${lines[idx].trim()}`);
      }
    }
  }
  return { matchedFiles, snippets };
}

/**
 * Production TypeScript Compiler AST + Barrel Re-Export + Input-Taint Analyzer (used by MCP in V2 & V3).
 */
export function analyzePackageExposureAst(
  packageName: string,
  vulnerableSymbols: string[],
  files: RepoFile[],
  declaredScope: 'dependencies' | 'devDependencies' = 'dependencies'
): AstExposureReport {
  const normalizedFiles = files
    .filter((f) => /\.[cm]?[jt]sx?$/i.test(f.path) && !f.path.includes('node_modules/'))
    .map((f) => ({ path: normalizePosix(f.path), content: f.content }));

  const allPaths = new Set(normalizedFiles.map((f) => f.path));
  const parsedMap = new Map<string, ts.SourceFile>();

  // Pass 1: Build direct package bindings, wrapper functions, barrel exports, and dynamic require detection
  // file -> localIdentifier -> { exportedSymbol: string | '*', viaBarrel: string | null }
  const packageBindings = new Map<
    string,
    Map<string, { symbol: string; viaBarrel: string | null }>
  >();
  // file -> exportedSymbolName -> { symbol: string, sourceFile: string }
  const fileReExports = new Map<string, Map<string, { symbol: string; sourceFile: string }>>();
  const barrelEdges: Array<{ barrelFile: string; targetFile: string }> = [];
  const directImports: string[] = [];
  const dynamicLoadingFiles = new Set<string>();

  for (const file of normalizedFiles) {
    const sf = ts.createSourceFile(
      file.path,
      file.content,
      ts.ScriptTarget.Latest,
      true,
      file.path.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    );
    parsedMap.set(file.path, sf);
    const localMap = new Map<string, { symbol: string; viaBarrel: string | null }>();

    const matchesPkg = (spec: string) =>
      spec === packageName || spec.startsWith(`${packageName}/`);

    const visitImports = (node: ts.Node) => {
      // ESM: import ... from 'pkg'
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        if (matchesPkg(spec)) {
          if (!directImports.includes(file.path)) directImports.push(file.path);
          const clause = node.importClause;
          if (clause) {
            if (clause.name) {
              localMap.set(clause.name.text, { symbol: '*', viaBarrel: null });
            }
            if (clause.namedBindings) {
              if (ts.isNamespaceImport(clause.namedBindings)) {
                localMap.set(clause.namedBindings.name.text, { symbol: '*', viaBarrel: null });
              } else if (ts.isNamedImports(clause.namedBindings)) {
                for (const el of clause.namedBindings.elements) {
                  const imported = el.propertyName ? el.propertyName.text : el.name.text;
                  localMap.set(el.name.text, { symbol: imported, viaBarrel: null });
                }
              }
            }
          }
        }
      }

      // CJS: const x = require('pkg') or dynamic require(expr)
      if (
        ts.isCallExpression(node) &&
        ((ts.isIdentifier(node.expression) && node.expression.text === 'require') ||
          node.expression.kind === ts.SyntaxKind.ImportKeyword)
      ) {
        const arg = node.arguments[0];
        if (arg && ts.isStringLiteral(arg)) {
          if (matchesPkg(arg.text)) {
            if (!directImports.includes(file.path)) directImports.push(file.path);
            if (ts.isVariableDeclaration(node.parent)) {
              if (ts.isIdentifier(node.parent.name)) {
                localMap.set(node.parent.name.text, { symbol: '*', viaBarrel: null });
              } else if (ts.isObjectBindingPattern(node.parent.name)) {
                for (const el of node.parent.name.elements) {
                  if (ts.isIdentifier(el.name)) {
                    const prop =
                      el.propertyName && ts.isIdentifier(el.propertyName)
                        ? el.propertyName.text
                        : el.name.text;
                    localMap.set(el.name.text, { symbol: prop, viaBarrel: null });
                  }
                }
              }
            }
          }
        } else if (arg && !ts.isStringLiteral(arg)) {
          // Non-literal dynamic require/import!
          dynamicLoadingFiles.add(file.path);
        }
      }

      // Detect eval / new Function dynamic execution
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === 'eval'
      ) {
        dynamicLoadingFiles.add(file.path);
      }

      ts.forEachChild(node, visitImports);
    };

    visitImports(sf);

    // Track `const instance = new ImportedClass(...)` so `instance.method(...)` resolves to the package!
    if (localMap.size > 0) {
      const visitInstances = (node: ts.Node) => {
        if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.initializer &&
          ts.isNewExpression(node.initializer)
        ) {
          const expr = node.initializer.expression;
          if (ts.isIdentifier(expr) && localMap.has(expr.text)) {
            const base = localMap.get(expr.text)!;
            localMap.set(node.name.text, base);
          } else if (
            ts.isPropertyAccessExpression(expr) &&
            ts.isIdentifier(expr.expression) &&
            localMap.has(expr.expression.text)
          ) {
            const base = localMap.get(expr.expression.text)!;
            localMap.set(node.name.text, {
              symbol: expr.name.text,
              viaBarrel: base.viaBarrel,
            });
          }
        }
        ts.forEachChild(node, visitInstances);
      };
      visitInstances(sf);
      packageBindings.set(file.path, localMap);
    }
  }

  // Pass 2: Propagate exported helper wrappers & barrel `export * from` / `export { x } from` (2 hops)
  for (let hop = 0; hop < 3; hop++) {
    for (const file of normalizedFiles) {
      const sf = parsedMap.get(file.path)!;
      const localBindings = packageBindings.get(file.path);
      const exportMap = fileReExports.get(file.path) ?? new Map<string, { symbol: string; sourceFile: string }>();

      for (const stmt of sf.statements) {
        // Case A: export * from './validators' or export { foo } from 'pkg' / './validators'
        if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
          const spec = stmt.moduleSpecifier.text;
          if (spec === packageName || spec.startsWith(`${packageName}/`)) {
            if (!stmt.exportClause) {
              exportMap.set('*', { symbol: '*', sourceFile: file.path });
            } else if (ts.isNamedExports(stmt.exportClause)) {
              for (const el of stmt.exportClause.elements) {
                const orig = el.propertyName ? el.propertyName.text : el.name.text;
                exportMap.set(el.name.text, { symbol: orig, sourceFile: file.path });
              }
            }
          } else {
            const target = resolveRelativeImport(file.path, spec, allPaths);
            if (target) {
              const targetExports = fileReExports.get(target);
              if (targetExports && targetExports.size > 0) {
                if (
                  !barrelEdges.some(
                    (e) => e.barrelFile === file.path && e.targetFile === target
                  )
                ) {
                  barrelEdges.push({ barrelFile: file.path, targetFile: target });
                }
                if (!stmt.exportClause) {
                  for (const [k, v] of targetExports.entries()) {
                    exportMap.set(k, v);
                  }
                } else if (ts.isNamedExports(stmt.exportClause)) {
                  for (const el of stmt.exportClause.elements) {
                    const orig = el.propertyName ? el.propertyName.text : el.name.text;
                    const found = targetExports.get(orig) ?? targetExports.get('*');
                    if (found) exportMap.set(el.name.text, found);
                  }
                }
              }
            }
          }
        }

        // Case B: Exported wrapper function in this file that internally calls a bound package symbol!
        if (
          localBindings &&
          localBindings.size > 0 &&
          ts.isFunctionDeclaration(stmt) &&
          stmt.name &&
          stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
        ) {
          const fnText = stmt.getText(sf);
          for (const [localId, info] of localBindings.entries()) {
            if (fnText.includes(localId)) {
              exportMap.set(stmt.name.text, {
                symbol: info.symbol === '*' ? stmt.name.text : info.symbol,
                sourceFile: file.path,
              });
            }
          }
        }

        // Case C: export const myHelper = (...) => pkg.fn(...)
        if (
          localBindings &&
          localBindings.size > 0 &&
          ts.isVariableStatement(stmt) &&
          stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
        ) {
          for (const decl of stmt.declarationList.declarations) {
            if (ts.isIdentifier(decl.name) && decl.initializer) {
              const initText = decl.initializer.getText(sf);
              for (const [localId, info] of localBindings.entries()) {
                if (initText.includes(localId)) {
                  exportMap.set(decl.name.text, {
                    symbol: info.symbol === '*' ? decl.name.text : info.symbol,
                    sourceFile: file.path,
                  });
                }
              }
            }
          }
        }
      }

      if (exportMap.size > 0) {
        fileReExports.set(file.path, exportMap);
      }

      // Pull imports from barrel / wrapper files into consumers
      for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
          const target = resolveRelativeImport(file.path, stmt.moduleSpecifier.text, allPaths);
          if (!target) continue;
          const targetExports = fileReExports.get(target);
          if (!targetExports || targetExports.size === 0) continue;

          const consumerMap =
            packageBindings.get(file.path) ??
            new Map<string, { symbol: string; viaBarrel: string | null }>();
          const clause = stmt.importClause;
          if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
            for (const el of clause.namedBindings.elements) {
              const imported = el.propertyName ? el.propertyName.text : el.name.text;
              const matched = targetExports.get(imported) ?? targetExports.get('*');
              if (matched && !consumerMap.has(el.name.text)) {
                consumerMap.set(el.name.text, {
                  symbol: matched.symbol === '*' ? imported : matched.symbol,
                  viaBarrel: target,
                });
              }
            }
          } else if (clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
            consumerMap.set(clause.namedBindings.name.text, {
              symbol: '*',
              viaBarrel: target,
            });
          }
          if (consumerMap.size > 0) packageBindings.set(file.path, consumerMap);
        }
      }
    }
  }

  // Pass 3: Inspect call sites, symbol match, constant-folded arguments vs untrusted taint
  const callSites: CallSiteEvidence[] = [];
  const targetSymbolSet = new Set(vulnerableSymbols.map((s) => s.toLowerCase()));

  for (const file of normalizedFiles) {
    const bindings = packageBindings.get(file.path);
    if (!bindings || bindings.size === 0) continue;
    const sf = parsedMap.get(file.path)!;
    const lines = file.content.split(/\r?\n/);

    // Collect top-level const string/number literals in this file for constant-propagation check
    const localConstants = new Set<string>();
    const localTaintedVars = new Map<string, string>();

    const scanDecls = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        const init = node.initializer;
        if (
          ts.isStringLiteral(init) ||
          ts.isNumericLiteral(init) ||
          init.kind === ts.SyntaxKind.TrueKeyword ||
          init.kind === ts.SyntaxKind.FalseKeyword
        ) {
          localConstants.add(node.name.text);
        } else if (ts.isObjectLiteralExpression(init)) {
          const allPropsLiteral = init.properties.every(
            (p) =>
              ts.isPropertyAssignment(p) &&
              (ts.isStringLiteral(p.initializer) || ts.isNumericLiteral(p.initializer))
          );
          if (allPropsLiteral) localConstants.add(node.name.text);
        } else {
          const initText = init.getText(sf);
          const matchedTaint = UNTRUSTED_IDENTIFIERS.find((u) => initText.includes(u));
          if (matchedTaint) {
            localTaintedVars.set(node.name.text, matchedTaint);
          }
        }
      }
      // Destructuring from req.body / req.query: const { range } = req.body
      if (
        ts.isVariableDeclaration(node) &&
        ts.isObjectBindingPattern(node.name) &&
        node.initializer
      ) {
        const initText = node.initializer.getText(sf);
        const matchedTaint = UNTRUSTED_IDENTIFIERS.find((u) => initText.includes(u));
        if (matchedTaint) {
          for (const el of node.name.elements) {
            if (ts.isIdentifier(el.name)) {
              localTaintedVars.set(el.name.text, matchedTaint);
            }
          }
        }
      }
      ts.forEachChild(node, scanDecls);
    };
    scanDecls(sf);

    const visitCalls = (node: ts.Node) => {
      if (ts.isCallExpression(node)) {
        let boundInfo: { symbol: string; viaBarrel: string | null } | undefined;
        let invokedSymbol = '';

        if (ts.isIdentifier(node.expression)) {
          const b = bindings.get(node.expression.text);
          if (b) {
            boundInfo = b;
            invokedSymbol = b.symbol === '*' ? node.expression.text : b.symbol;
          }
        } else if (
          ts.isPropertyAccessExpression(node.expression) &&
          ts.isIdentifier(node.expression.expression)
        ) {
          const b = bindings.get(node.expression.expression.text);
          if (b) {
            boundInfo = b;
            invokedSymbol = node.expression.name.text;
          }
        }

        if (boundInfo) {
          const symbolRelevant =
            targetSymbolSet.size === 0 ||
            targetSymbolSet.has('*') ||
            targetSymbolSet.has(invokedSymbol.toLowerCase()) ||
            boundInfo.viaBarrel !== null;

          if (symbolRelevant) {
            const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
            const lineNum = pos.line + 1;

            // Check arguments for untrusted taint vs pure constants
            let taintSource: string | null = null;
            let allArgsConstant = node.arguments.length > 0;

            for (const arg of node.arguments) {
              const argText = arg.getText(sf);
              const directTaint = UNTRUSTED_IDENTIFIERS.find((u) => argText.includes(u));
              if (directTaint) {
                taintSource = directTaint;
                allArgsConstant = false;
              } else if (ts.isIdentifier(arg)) {
                if (localTaintedVars.has(arg.text)) {
                  taintSource = localTaintedVars.get(arg.text)!;
                  allArgsConstant = false;
                } else if (!localConstants.has(arg.text)) {
                  allArgsConstant = false;
                }
              } else if (
                ts.isPropertyAccessExpression(arg) &&
                argText === 'process.version'
              ) {
                // process.version is runtime-constant safe
              } else if (
                !ts.isStringLiteral(arg) &&
                !ts.isNumericLiteral(arg) &&
                arg.kind !== ts.SyntaxKind.TrueKeyword &&
                arg.kind !== ts.SyntaxKind.FalseKeyword
              ) {
                allArgsConstant = false;
              }
            }

            // Also inspect enclosing function parameters if inside an HTTP handler (req, res)
            if (!taintSource && !allArgsConstant) {
              let parent: ts.Node | undefined = node.parent;
              while (parent) {
                if (
                  ts.isFunctionDeclaration(parent) ||
                  ts.isArrowFunction(parent) ||
                  ts.isMethodDeclaration(parent)
                ) {
                  const fnBody = parent.getText(sf);
                  const found = UNTRUSTED_IDENTIFIERS.find((u) => fnBody.includes(u));
                  if (found) taintSource = found;
                  break;
                }
                parent = parent.parent;
              }
            }

            const snippet = lines
              .slice(Math.max(0, lineNum - 2), Math.min(lines.length, lineNum + 1))
              .join('\n')
              .trim();

            callSites.push({
              file: file.path,
              line: lineNum,
              codeSnippet: snippet,
              importedViaBarrel: boundInfo.viaBarrel,
              calledSymbol: invokedSymbol,
              taintSource,
              isConstantArgOnly: allArgsConstant && !taintSource,
              isTestOrDevFile: isTestFilePath(file.path) || declaredScope === 'devDependencies',
            });
          }
        }
      }
      ts.forEachChild(node, visitCalls);
    };

    visitCalls(sf);
  }

  // Compute deterministic evidence hint for the Adversarial Verifier Gate
  const prodCallSites = callSites.filter((c) => !c.isTestOrDevFile);
  let deterministicHint: ExposureVerdict;

  if (prodCallSites.some((c) => c.taintSource !== null || !c.isConstantArgOnly)) {
    deterministicHint = 'CONFIRMED_EXPLOITABLE';
  } else if (prodCallSites.length > 0 && prodCallSites.every((c) => c.isConstantArgOnly)) {
    deterministicHint = 'REACHABLE_STATIC_SAFE';
  } else if (callSites.length > 0 && prodCallSites.length === 0) {
    deterministicHint = 'DEV_OR_TEST_ONLY';
  } else if (dynamicLoadingFiles.size > 0 || normalizedFiles.length === 0) {
    // Epistemic guard: zero static call sites + dynamic require/eval ≠ SAFE!
    deterministicHint = 'INSUFFICIENT_EVIDENCE';
  } else {
    deterministicHint = 'VERIFIED_UNREACHABLE';
  }

  return {
    packageName,
    filesScanned: normalizedFiles.length,
    directImports,
    barrelReExports: barrelEdges,
    dynamicLoadingFiles: Array.from(dynamicLoadingFiles),
    callSites,
    deterministicHint,
  };
}
