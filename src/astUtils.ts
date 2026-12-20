import * as ts from 'typescript';

/** Parses TypeScript or JavaScript source text into a `ts.SourceFile`. */
export function parseSourceAst(
  filePath: string,
  content: string
): ts.SourceFile {
  const lower = filePath.toLowerCase();
  const scriptKind = lower.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : lower.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : lower.endsWith('.ts')
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;

  return ts.createSourceFile(
    filePath,
    content,
    ts.ScriptTarget.Latest,
    true,
    scriptKind
  );
}

/** Returns 1-based line, 1-based column, and trimmed line snippet for an AST node. */
export function getNodeLocation(
  sourceFile: ts.SourceFile,
  node: ts.Node,
  lines: readonly string[]
): { line: number; column: number; snippet: string } {
  const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const line = pos.line + 1;
  const column = pos.character + 1;
  const snippet = (lines[line - 1] ?? '').trim();
  return { line, column, snippet };
}

/** Walks every AST node recursively. */
export function walkAst(
  node: ts.Node,
  visitor: (current: ts.Node) => void
): void {
  visitor(node);
  ts.forEachChild(node, (child) => walkAst(child, visitor));
}

/** Returns true when a node is an interpolated template string or string concatenation. */
export function isDynamicStringExpression(node: ts.Node | undefined): boolean {
  if (!node) {
    return false;
  }
  if (ts.isTemplateExpression(node)) {
    return true;
  }
  if (
    ts.isBinaryExpression(node) &&
    node.operatorToken.kind === ts.SyntaxKind.PlusToken
  ) {
    return true;
  }
  return false;
}

const REQUEST_INPUT_PATTERN =
  /\b(?:(?:req|request|ctx)\.(?:body|query|params|headers)|(?:c|ctx)\.req\.(?:query|param|header|json|parseBody))\b/;

const DIRECT_REQUEST_COLLECTION_PATTERN =
  /^(?:req|request|ctx)\.(?:body|query|params)$/;

/** Returns true if an expression references HTTP request user input (`req.body/query/params/headers`). */
export function referencesRequestInput(
  node: ts.Node | undefined,
  sourceFile: ts.SourceFile
): boolean {
  if (!node) {
    return false;
  }
  const text = node.getText(sourceFile);
  return REQUEST_INPUT_PATTERN.test(text);
}

/** Returns true when an expression directly passes an entire request collection object (e.g. `req.body` or `req.query`). */
export function isDirectRequestCollection(
  node: ts.Node | undefined,
  sourceFile: ts.SourceFile
): boolean {
  if (!node) {
    return false;
  }
  return DIRECT_REQUEST_COLLECTION_PATTERN.test(node.getText(sourceFile).trim());
}

/** Extracts an object literal property by name. */
export function getObjectProperty(
  obj: ts.ObjectLiteralExpression,
  propName: string
): ts.ObjectLiteralElementLike | undefined {
  for (const prop of obj.properties) {
    if (
      ts.isPropertyAssignment(prop) &&
      ts.isIdentifier(prop.name) &&
      prop.name.text === propName
    ) {
      return prop;
    }
  }
  return undefined;
}
