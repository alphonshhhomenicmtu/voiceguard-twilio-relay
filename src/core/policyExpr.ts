/**
 * Fail-closed recursive-descent AST policy expression evaluator.
 * Zero eval(), zero Function(), zero dynamic property lookup, bounded AST nodes and depth.
 *
 * Supported grammar:
 *   expr       := or_expr
 *   or_expr    := and_expr ( 'or' and_expr )*
 *   and_expr   := not_expr ( 'and' not_expr )*
 *   not_expr   := 'not' not_expr | comparison
 *   comparison := unary ( ('==' | '!=' | '<' | '<=' | '>' | '>=' | 'in' | 'not in') unary )*
 *   unary      := ('+' | '-') unary | primary
 *   primary    := NUMBER | STRING | BOOLEAN | NULL | IDENT | '(' expr ')' | tuple_or_list
 */

export class PolicyEvaluationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyEvaluationError';
  }
}

const MAX_POLICY_EXPR_CHARS = 4096;

const FORBIDDEN_IDENTIFIERS: ReadonlySet<string> = new Set([
  '__proto__',
  'prototype',
  'constructor',
  'eval',
  'Function',
  'globalThis',
  'process',
  'window',
  'require',
  'import',
]);

type TokenType =
  | 'NUMBER'
  | 'STRING'
  | 'IDENT'
  | 'OP'
  | 'LPAREN'
  | 'RPAREN'
  | 'LBRACKET'
  | 'RBRACKET'
  | 'COMMA'
  | 'EOF';

interface Token {
  readonly type: TokenType;
  readonly value: string;
  readonly pos: number;
}

type AstNode =
  | { readonly kind: 'Literal'; readonly value: string | number | boolean | null }
  | { readonly kind: 'Ident'; readonly name: string }
  | { readonly kind: 'List'; readonly elements: readonly AstNode[] }
  | { readonly kind: 'Unary'; readonly op: 'not' | '+' | '-'; readonly operand: AstNode }
  | { readonly kind: 'BoolOp'; readonly op: 'and' | 'or'; readonly left: AstNode; readonly right: AstNode }
  | {
      readonly kind: 'Compare';
      readonly left: AstNode;
      readonly ops: readonly CompareOp[];
      readonly comparators: readonly AstNode[];
    };

type CompareOp = '==' | '!=' | '<' | '<=' | '>' | '>=' | 'in' | 'not in';

function tokenize(expr: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;

  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(', pos: i++ });
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')', pos: i++ });
      continue;
    }
    if (ch === '[') {
      tokens.push({ type: 'LBRACKET', value: '[', pos: i++ });
      continue;
    }
    if (ch === ']') {
      tokens.push({ type: 'RBRACKET', value: ']', pos: i++ });
      continue;
    }
    if (ch === ',') {
      tokens.push({ type: 'COMMA', value: ',', pos: i++ });
      continue;
    }

    const two = expr.slice(i, i + 2);
    if (two === '==' || two === '!=' || two === '<=' || two === '>=') {
      tokens.push({ type: 'OP', value: two, pos: i });
      i += 2;
      continue;
    }
    if (ch === '<' || ch === '>' || ch === '+' || ch === '-') {
      tokens.push({ type: 'OP', value: ch, pos: i++ });
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      const start = i++;
      let out = '';
      let closed = false;
      while (i < expr.length) {
        const c = expr[i++];
        if (c === '\\') {
          if (i >= expr.length) {
            throw new PolicyEvaluationError(`Unterminated escape in string at position ${start}`);
          }
          const esc = expr[i++];
          if (esc === 'n') out += '\n';
          else if (esc === 't') out += '\t';
          else if (esc === quote || esc === '\\') out += esc;
          else throw new PolicyEvaluationError(`Unsupported string escape \\${esc}`);
          continue;
        }
        if (c === quote) {
          closed = true;
          break;
        }
        out += c;
      }
      if (!closed) {
        throw new PolicyEvaluationError(`Unterminated string literal at position ${start}`);
      }
      tokens.push({ type: 'STRING', value: out, pos: start });
      continue;
    }

    if (/[0-9]/.test(ch)) {
      const start = i;
      let hasDot = false;
      while (i < expr.length && (/[0-9]/.test(expr[i]) || (!hasDot && expr[i] === '.'))) {
        if (expr[i] === '.') hasDot = true;
        i++;
      }
      if (i < expr.length && (expr[i] === 'e' || expr[i] === 'E')) {
        i++;
        if (i < expr.length && (expr[i] === '+' || expr[i] === '-')) i++;
        const expStart = i;
        while (i < expr.length && /[0-9]/.test(expr[i])) i++;
        if (i === expStart) {
          throw new PolicyEvaluationError(`Malformed exponent in numeric literal at position ${start}`);
        }
      }
      const raw = expr.slice(start, i);
      const parsed = Number(raw);
      if (!Number.isFinite(parsed)) {
        throw new PolicyEvaluationError(`Non-finite numeric literal ${raw}`);
      }
      tokens.push({ type: 'NUMBER', value: raw, pos: start });
      continue;
    }

    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < expr.length && /[A-Za-z0-9_]/.test(expr[i])) {
        i++;
      }
      tokens.push({ type: 'IDENT', value: expr.slice(start, i), pos: start });
      continue;
    }

    throw new PolicyEvaluationError(`Disallowed syntax token '${ch}' at position ${i}`);
  }

  tokens.push({ type: 'EOF', value: '', pos: expr.length });
  return tokens;
}

class PolicyParser {
  private readonly tokens: Token[];
  private pos = 0;
  private nodeCount = 0;
  private readonly maxNodes: number;
  private readonly maxDepth: number;

  constructor(tokens: Token[], maxNodes: number, maxDepth: number) {
    this.tokens = tokens;
    this.maxNodes = maxNodes;
    this.maxDepth = maxDepth;
  }

  parse(): AstNode {
    const ast = this.parseOr(1);
    if (this.peek().type !== 'EOF') {
      throw new PolicyEvaluationError(
        `Unexpected token '${this.peek().value}' at position ${this.peek().pos}`,
      );
    }
    return ast;
  }

  private peek(offset = 0): Token {
    return this.tokens[Math.min(this.pos + offset, this.tokens.length - 1)];
  }

  private advance(): Token {
    const tok = this.peek();
    if (this.pos < this.tokens.length - 1) {
      this.pos += 1;
    }
    return tok;
  }

  private guardNode(depth: number): void {
    if (depth > this.maxDepth) {
      throw new PolicyEvaluationError(`Policy AST exceeds maxDepth=${this.maxDepth}`);
    }
    this.nodeCount += 1;
    if (this.nodeCount > this.maxNodes) {
      throw new PolicyEvaluationError(`Policy AST exceeds maxNodes=${this.maxNodes}`);
    }
  }

  private parseOr(depth: number): AstNode {
    this.guardNode(depth);
    let left = this.parseAnd(depth + 1);
    while (this.peek().type === 'IDENT' && this.peek().value === 'or') {
      this.advance();
      this.guardNode(depth);
      const right = this.parseAnd(depth + 1);
      left = { kind: 'BoolOp', op: 'or', left, right };
    }
    return left;
  }

  private parseAnd(depth: number): AstNode {
    this.guardNode(depth);
    let left = this.parseNot(depth + 1);
    while (this.peek().type === 'IDENT' && this.peek().value === 'and') {
      this.advance();
      this.guardNode(depth);
      const right = this.parseNot(depth + 1);
      left = { kind: 'BoolOp', op: 'and', left, right };
    }
    return left;
  }

  private parseNot(depth: number): AstNode {
    this.guardNode(depth);
    if (this.peek().type === 'IDENT' && this.peek().value === 'not') {
      this.advance();
      const operand = this.parseNot(depth + 1);
      return { kind: 'Unary', op: 'not', operand };
    }
    return this.parseComparison(depth + 1);
  }

  private parseComparison(depth: number): AstNode {
    this.guardNode(depth);
    const left = this.parseUnary(depth + 1);
    const ops: CompareOp[] = [];
    const comparators: AstNode[] = [];

    while (true) {
      const tok = this.peek();
      let op: CompareOp | null = null;
      if (tok.type === 'OP' && (tok.value === '==' || tok.value === '!=' || tok.value === '<' || tok.value === '<=' || tok.value === '>' || tok.value === '>=')) {
        op = tok.value;
        this.advance();
      } else if (tok.type === 'IDENT' && tok.value === 'in') {
        op = 'in';
        this.advance();
      } else if (
        tok.type === 'IDENT' &&
        tok.value === 'not' &&
        this.peek(1).type === 'IDENT' &&
        this.peek(1).value === 'in'
      ) {
        op = 'not in';
        this.advance();
        this.advance();
      }

      if (!op) {
        break;
      }
      this.guardNode(depth);
      ops.push(op);
      comparators.push(this.parseUnary(depth + 1));
    }

    if (ops.length === 0) {
      return left;
    }
    return { kind: 'Compare', left, ops, comparators };
  }

  private parseUnary(depth: number): AstNode {
    this.guardNode(depth);
    const tok = this.peek();
    if (tok.type === 'OP' && (tok.value === '+' || tok.value === '-')) {
      this.advance();
      const operand = this.parseUnary(depth + 1);
      return { kind: 'Unary', op: tok.value, operand };
    }
    return this.parsePrimary(depth + 1);
  }

  private parsePrimary(depth: number): AstNode {
    this.guardNode(depth);
    const tok = this.peek();

    if (tok.type === 'NUMBER') {
      this.advance();
      return { kind: 'Literal', value: Number(tok.value) };
    }
    if (tok.type === 'STRING') {
      this.advance();
      return { kind: 'Literal', value: tok.value };
    }
    if (tok.type === 'IDENT') {
      this.advance();
      if (tok.value === 'true' || tok.value === 'True') {
        return { kind: 'Literal', value: true };
      }
      if (tok.value === 'false' || tok.value === 'False') {
        return { kind: 'Literal', value: false };
      }
      if (tok.value === 'null' || tok.value === 'None') {
        return { kind: 'Literal', value: null };
      }
      if (tok.value.startsWith('_') || FORBIDDEN_IDENTIFIERS.has(tok.value)) {
        throw new PolicyEvaluationError(`Private or forbidden identifier '${tok.value}'`);
      }
      // Explicitly block function calls like foo(...)
      if (this.peek().type === 'LPAREN') {
        throw new PolicyEvaluationError(`Function calls are forbidden in policy expressions: '${tok.value}()'`);
      }
      return { kind: 'Ident', name: tok.value };
    }

    if (tok.type === 'LBRACKET') {
      this.advance();
      const elements: AstNode[] = [];
      if (this.peek().type !== 'RBRACKET') {
        while (true) {
          elements.push(this.parseOr(depth + 1));
          if (this.peek().type === 'COMMA') {
            this.advance();
            if (this.peek().type === 'RBRACKET') break;
          } else {
            break;
          }
        }
      }
      if (this.peek().type !== 'RBRACKET') {
        throw new PolicyEvaluationError('Unclosed list literal in policy expression');
      }
      this.advance();
      return { kind: 'List', elements };
    }

    if (tok.type === 'LPAREN') {
      this.advance();
      if (this.peek().type === 'RPAREN') {
        this.advance();
        return { kind: 'List', elements: [] };
      }
      const first = this.parseOr(depth + 1);
      if (this.peek().type === 'COMMA') {
        const elements: AstNode[] = [first];
        while (this.peek().type === 'COMMA') {
          this.advance();
          if (this.peek().type === 'RPAREN') break;
          elements.push(this.parseOr(depth + 1));
        }
        if (this.peek().type !== 'RPAREN') {
          throw new PolicyEvaluationError('Unclosed tuple literal in policy expression');
        }
        this.advance();
        return { kind: 'List', elements };
      }
      if (this.peek().type !== 'RPAREN') {
        throw new PolicyEvaluationError('Unclosed parenthesized policy expression');
      }
      this.advance();
      return first;
    }

    throw new PolicyEvaluationError(
      `Unexpected token '${tok.value || tok.type}' at position ${tok.pos}`,
    );
  }
}

export class SafePolicyExpressionEvaluator {
  readonly maxNodes: number;
  readonly maxDepth: number;

  constructor(maxNodes = 64, maxDepth = 16) {
    if (!Number.isSafeInteger(maxNodes) || maxNodes <= 0) {
      throw new RangeError('maxNodes must be a positive integer');
    }
    if (!Number.isSafeInteger(maxDepth) || maxDepth <= 0) {
      throw new RangeError('maxDepth must be a positive integer');
    }
    this.maxNodes = maxNodes;
    this.maxDepth = maxDepth;
  }

  /**
   * Parse and structurally validate a policy condition expression.
   */
  parseAndValidate(expr: string): AstNode {
    if (typeof expr !== 'string' || expr.trim().length === 0) {
      throw new PolicyEvaluationError('Policy expression must be a non-empty string');
    }
    if (expr.length > MAX_POLICY_EXPR_CHARS) {
      throw new PolicyEvaluationError(`Policy expression exceeds ${MAX_POLICY_EXPR_CHARS} characters`);
    }
    const tokens = tokenize(expr);
    // Allow internal grammar chain depth while still strictly capping user expression nesting.
    const parser = new PolicyParser(tokens, this.maxNodes, this.maxDepth * 6);
    return parser.parse();
  }

  /**
   * Evaluate a validated AST boolean expression strictly against `variables`.
   */
  evaluate(expr: string, variables: Readonly<Record<string, unknown>>): boolean {
    const ast = this.parseAndValidate(expr);
    const result = this.evalNode(ast, variables);
    if (typeof result !== 'boolean') {
      throw new PolicyEvaluationError(
        `Policy expression must return boolean, got ${typeof result}`,
      );
    }
    return result;
  }

  private evalNode(node: AstNode, variables: Readonly<Record<string, unknown>>): unknown {
    switch (node.kind) {
      case 'Literal':
        return node.value;
      case 'Ident': {
        if (!Object.prototype.hasOwnProperty.call(variables, node.name)) {
          throw new PolicyEvaluationError(`Unknown policy variable '${node.name}'`);
        }
        const value = variables[node.name];
        if (typeof value === 'number' && !Number.isFinite(value)) {
          throw new PolicyEvaluationError(`Non-finite variable value for '${node.name}'`);
        }
        return value;
      }
      case 'List':
        return node.elements.map((el) => this.evalNode(el, variables));
      case 'Unary': {
        const operand = this.evalNode(node.operand, variables);
        if (node.op === 'not') {
          if (typeof operand !== 'boolean') {
            throw new PolicyEvaluationError("'not' operand must be boolean");
          }
          return !operand;
        }
        if (typeof operand !== 'number' || !Number.isFinite(operand)) {
          throw new PolicyEvaluationError('Numeric unary operator requires a finite number');
        }
        return node.op === '-' ? -operand : +operand;
      }
      case 'BoolOp': {
        const left = this.evalNode(node.left, variables);
        if (typeof left !== 'boolean') {
          throw new PolicyEvaluationError(`'${node.op}' left operand must be boolean`);
        }
        if (node.op === 'and') {
          if (!left) return false;
          const right = this.evalNode(node.right, variables);
          if (typeof right !== 'boolean') {
            throw new PolicyEvaluationError("'and' right operand must be boolean");
          }
          return right;
        }
        if (left) return true;
        const right = this.evalNode(node.right, variables);
        if (typeof right !== 'boolean') {
          throw new PolicyEvaluationError("'or' right operand must be boolean");
        }
        return right;
      }
      case 'Compare': {
        let left = this.evalNode(node.left, variables);
        for (let i = 0; i < node.ops.length; i++) {
          const op = node.ops[i];
          const right = this.evalNode(node.comparators[i], variables);
          if (!this.applyCompare(op, left, right)) {
            return false;
          }
          left = right;
        }
        return true;
      }
    }
  }

  private applyCompare(op: CompareOp, left: unknown, right: unknown): boolean {
    if (op === '==') return left === right;
    if (op === '!=') return left !== right;
    if (op === '<' || op === '<=' || op === '>' || op === '>=') {
      if (
        (typeof left === 'number' && typeof right === 'number') ||
        (typeof left === 'string' && typeof right === 'string')
      ) {
        if (op === '<') return left < right;
        if (op === '<=') return left <= right;
        if (op === '>') return left > right;
        return left >= right;
      }
      throw new PolicyEvaluationError(
        `Incompatible comparison types for '${op}': ${typeof left} vs ${typeof right}`,
      );
    }
    if (op === 'in' || op === 'not in') {
      let contains = false;
      if (Array.isArray(right)) {
        contains = right.includes(left);
      } else if (typeof right === 'string' && typeof left === 'string') {
        contains = right.includes(left);
      } else {
        throw new PolicyEvaluationError(`'${op}' requires a list/tuple or string right-hand side`);
      }
      return op === 'in' ? contains : !contains;
    }
    throw new PolicyEvaluationError(`Unsupported comparison operator '${String(op)}'`);
  }
}
