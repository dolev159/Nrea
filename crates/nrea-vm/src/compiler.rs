//! Compiler from the NREA VM DSL and a text assembler into canonical bytecode.

use crate::opcode::Op;
use crate::value::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct CompiledProgram {
    pub constants: Vec<Value>,
    pub strings: Vec<String>,
    pub code: Vec<u8>,
    pub entries: BTreeMap<String, EntryPoint>,
}

#[derive(Debug, Clone)]
pub struct EntryPoint {
    pub offset: u16,
    pub arity: u8,
}

#[derive(Debug, Clone)]
enum Tok {
    Ident(String),
    Int(i64),
    Str(String),
    Fn,
    If,
    Else,
    Return,
    True,
    False,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
    AndAnd,
    OrOr,
    Bang,
    Assign,
}

struct Lexer<'a> {
    src: &'a str,
    i: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, i: 0 }
    }

    fn peek(&self) -> Option<char> {
        self.src[self.i..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.i += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        loop {
            while matches!(self.peek(), Some(c) if c.is_whitespace()) {
                self.bump();
            }
            if self.src[self.i..].starts_with("//") || self.src[self.i..].starts_with('#') {
                while let Some(c) = self.peek() {
                    self.bump();
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn next_tok(&mut self) -> Result<Option<Tok>, String> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Ok(None);
        };
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = self.i;
            self.bump();
            while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_') {
                self.bump();
            }
            let ident = &self.src[start..self.i];
            return Ok(Some(match ident {
                "fn" => Tok::Fn,
                "if" => Tok::If,
                "else" => Tok::Else,
                "return" => Tok::Return,
                "true" => Tok::True,
                "false" => Tok::False,
                other => Tok::Ident(other.to_string()),
            }));
        }
        if ch.is_ascii_digit()
            || (ch == '-'
                && self.src[self.i + 1..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit()))
        {
            let start = self.i;
            if ch == '-' {
                self.bump();
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.bump();
            }
            let n: i64 = self.src[start..self.i]
                .parse()
                .map_err(|_| format!("invalid integer {}", &self.src[start..self.i]))?;
            return Ok(Some(Tok::Int(n)));
        }
        if ch == '"' {
            self.bump();
            let mut out = String::new();
            loop {
                match self.bump() {
                    Some('"') => break,
                    Some('\\') => match self.bump() {
                        Some('n') => out.push('\n'),
                        Some('t') => out.push('\t'),
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => out.push(other),
                        None => return Err("unterminated string escape".into()),
                    },
                    Some(c) => out.push(c),
                    None => return Err("unterminated string literal".into()),
                }
            }
            return Ok(Some(Tok::Str(out)));
        }
        self.bump();
        let tok = match ch {
            '(' => Tok::LParen,
            ')' => Tok::RParen,
            '{' => Tok::LBrace,
            '}' => Tok::RBrace,
            ',' => Tok::Comma,
            ';' => Tok::Semi,
            '+' => Tok::Plus,
            '-' => Tok::Minus,
            '*' => Tok::Star,
            '<' => {
                if self.peek() == Some('=') {
                    self.bump();
                    Tok::Le
                } else {
                    Tok::Lt
                }
            }
            '>' => {
                if self.peek() == Some('=') {
                    self.bump();
                    Tok::Ge
                } else {
                    Tok::Gt
                }
            }
            '=' => {
                if self.peek() == Some('=') {
                    self.bump();
                    Tok::EqEq
                } else {
                    Tok::Assign
                }
            }
            '!' => {
                if self.peek() == Some('=') {
                    self.bump();
                    Tok::NotEq
                } else {
                    Tok::Bang
                }
            }
            '&' => {
                if self.peek() == Some('&') {
                    self.bump();
                    Tok::AndAnd
                } else {
                    return Err("expected &&".into());
                }
            }
            '|' => {
                if self.peek() == Some('|') {
                    self.bump();
                    Tok::OrOr
                } else {
                    return Err("expected ||".into());
                }
            }
            other => return Err(format!("unexpected character '{other}'")),
        };
        Ok(Some(tok))
    }
}

struct Parser {
    tokens: Vec<Tok>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.i)
    }

    fn bump(&mut self) -> Option<Tok> {
        let tok = self.tokens.get(self.i).cloned();
        if tok.is_some() {
            self.i += 1;
        }
        tok
    }

    fn eat(&mut self, pred: impl Fn(&Tok) -> bool, what: &str) -> Result<Tok, String> {
        match self.peek() {
            Some(t) if pred(t) => self.bump().ok_or_else(|| format!("expected {what}")),
            other => Err(format!("expected {what}, found {other:?}")),
        }
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Int(i64),
    Bool(bool),
    Str(String),
    Var(String),
    Unary(UnOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
}

#[derive(Debug, Clone, Copy)]
enum UnOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Debug, Clone)]
enum Stmt {
    Return(Expr),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    Expr(Expr),
}

#[derive(Debug, Clone)]
struct Function {
    name: String,
    params: Vec<String>,
    body: Vec<Stmt>,
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let mut lex = Lexer::new(src);
    let mut out = Vec::new();
    while let Some(tok) = lex.next_tok()? {
        out.push(tok);
    }
    Ok(out)
}

fn parse_program(src: &str) -> Result<Vec<Function>, String> {
    let mut p = Parser {
        tokens: tokenize(src)?,
        i: 0,
    };
    let mut fns = Vec::new();
    while p.peek().is_some() {
        fns.push(parse_fn(&mut p)?);
    }
    if fns.is_empty() {
        return Err("DSL source contains no functions".into());
    }
    Ok(fns)
}

fn parse_fn(p: &mut Parser) -> Result<Function, String> {
    p.eat(|t| matches!(t, Tok::Fn), "fn")?;
    let name = match p.bump() {
        Some(Tok::Ident(n)) => n,
        other => return Err(format!("expected function name, found {other:?}")),
    };
    p.eat(|t| matches!(t, Tok::LParen), "(")?;
    let mut params = Vec::new();
    if !matches!(p.peek(), Some(Tok::RParen)) {
        loop {
            match p.bump() {
                Some(Tok::Ident(n)) => params.push(n),
                other => return Err(format!("expected parameter name, found {other:?}")),
            }
            if matches!(p.peek(), Some(Tok::Comma)) {
                p.bump();
                continue;
            }
            break;
        }
    }
    p.eat(|t| matches!(t, Tok::RParen), ")")?;
    p.eat(|t| matches!(t, Tok::LBrace), "{")?;
    let body = parse_block(p)?;
    Ok(Function { name, params, body })
}

fn parse_block(p: &mut Parser) -> Result<Vec<Stmt>, String> {
    let mut body = Vec::new();
    while !matches!(p.peek(), Some(Tok::RBrace) | None) {
        body.push(parse_stmt(p)?);
    }
    p.eat(|t| matches!(t, Tok::RBrace), "}")?;
    Ok(body)
}

fn parse_stmt(p: &mut Parser) -> Result<Stmt, String> {
    match p.peek() {
        Some(Tok::Return) => {
            p.bump();
            let expr = parse_expr(p)?;
            let _ = matches!(p.peek(), Some(Tok::Semi)).then(|| p.bump());
            Ok(Stmt::Return(expr))
        }
        Some(Tok::If) => {
            p.bump();
            let cond = parse_expr(p)?;
            p.eat(|t| matches!(t, Tok::LBrace), "{")?;
            let then_body = parse_block(p)?;
            let else_body = if matches!(p.peek(), Some(Tok::Else)) {
                p.bump();
                p.eat(|t| matches!(t, Tok::LBrace), "{")?;
                parse_block(p)?
            } else {
                Vec::new()
            };
            Ok(Stmt::If(cond, then_body, else_body))
        }
        _ => {
            let expr = parse_expr(p)?;
            let _ = matches!(p.peek(), Some(Tok::Semi)).then(|| p.bump());
            Ok(Stmt::Expr(expr))
        }
    }
}

fn parse_expr(p: &mut Parser) -> Result<Expr, String> {
    parse_or(p)
}

fn parse_or(p: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_and(p)?;
    while matches!(p.peek(), Some(Tok::OrOr)) {
        p.bump();
        let right = parse_and(p)?;
        left = Expr::Binary(BinOp::Or, Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(p: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_cmp(p)?;
    while matches!(p.peek(), Some(Tok::AndAnd)) {
        p.bump();
        let right = parse_cmp(p)?;
        left = Expr::Binary(BinOp::And, Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_cmp(p: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_add(p)?;
    loop {
        let op = match p.peek() {
            Some(Tok::EqEq) => BinOp::Eq,
            Some(Tok::NotEq) => BinOp::Ne,
            Some(Tok::Lt) => BinOp::Lt,
            Some(Tok::Le) => BinOp::Le,
            Some(Tok::Gt) => BinOp::Gt,
            Some(Tok::Ge) => BinOp::Ge,
            _ => break,
        };
        p.bump();
        let right = parse_add(p)?;
        left = Expr::Binary(op, Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_add(p: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_mul(p)?;
    loop {
        let op = match p.peek() {
            Some(Tok::Plus) => BinOp::Add,
            Some(Tok::Minus) => BinOp::Sub,
            _ => break,
        };
        p.bump();
        let right = parse_mul(p)?;
        left = Expr::Binary(op, Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_mul(p: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_unary(p)?;
    while matches!(p.peek(), Some(Tok::Star)) {
        p.bump();
        let right = parse_unary(p)?;
        left = Expr::Binary(BinOp::Mul, Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_unary(p: &mut Parser) -> Result<Expr, String> {
    if matches!(p.peek(), Some(Tok::Bang)) {
        p.bump();
        return Ok(Expr::Unary(UnOp::Not, Box::new(parse_unary(p)?)));
    }
    if matches!(p.peek(), Some(Tok::Minus)) {
        p.bump();
        return Ok(Expr::Unary(UnOp::Neg, Box::new(parse_unary(p)?)));
    }
    parse_primary(p)
}

fn parse_primary(p: &mut Parser) -> Result<Expr, String> {
    match p.bump() {
        Some(Tok::Int(n)) => Ok(Expr::Int(n)),
        Some(Tok::True) => Ok(Expr::Bool(true)),
        Some(Tok::False) => Ok(Expr::Bool(false)),
        Some(Tok::Str(s)) => Ok(Expr::Str(s)),
        Some(Tok::Ident(name)) => {
            if matches!(p.peek(), Some(Tok::LParen)) {
                p.bump();
                let mut args = Vec::new();
                if !matches!(p.peek(), Some(Tok::RParen)) {
                    loop {
                        args.push(parse_expr(p)?);
                        if matches!(p.peek(), Some(Tok::Comma)) {
                            p.bump();
                            continue;
                        }
                        break;
                    }
                }
                p.eat(|t| matches!(t, Tok::RParen), ")")?;
                Ok(Expr::Call(name, args))
            } else {
                Ok(Expr::Var(name))
            }
        }
        Some(Tok::LParen) => {
            let e = parse_expr(p)?;
            p.eat(|t| matches!(t, Tok::RParen), ")")?;
            Ok(e)
        }
        other => Err(format!("expected expression, found {other:?}")),
    }
}

struct Emitter {
    constants: Vec<Value>,
    strings: Vec<String>,
    code: Vec<u8>,
}

impl Emitter {
    fn new() -> Self {
        Self {
            constants: Vec::new(),
            strings: Vec::new(),
            code: Vec::new(),
        }
    }

    fn intern_const(&mut self, v: Value) -> Result<u16, String> {
        if let Some(i) = self.constants.iter().position(|c| c == &v) {
            return u16::try_from(i).map_err(|_| "too many constants".into());
        }
        let i = self.constants.len();
        self.constants.push(v);
        u16::try_from(i).map_err(|_| "too many constants".into())
    }

    fn intern_str(&mut self, s: String) -> Result<u16, String> {
        if let Some(i) = self.strings.iter().position(|c| c == &s) {
            return u16::try_from(i).map_err(|_| "too many strings".into());
        }
        let i = self.strings.len();
        self.strings.push(s);
        u16::try_from(i).map_err(|_| "too many strings".into())
    }

    fn op(&mut self, op: Op) {
        self.code.push(op as u8);
    }

    fn u8(&mut self, v: u8) {
        self.code.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn here(&self) -> Result<u16, String> {
        u16::try_from(self.code.len()).map_err(|_| "bytecode exceeds 64KiB".into())
    }

    fn patch_u16(&mut self, at: usize, v: u16) {
        let bytes = v.to_le_bytes();
        self.code[at] = bytes[0];
        self.code[at + 1] = bytes[1];
    }
}

fn emit_expr(
    em: &mut Emitter,
    expr: &Expr,
    locals: &BTreeMap<String, u8>,
    functions: &BTreeMap<String, (u16, u8)>,
) -> Result<(), String> {
    match expr {
        Expr::Int(n) => {
            em.op(Op::PushI64);
            em.i64(*n);
        }
        Expr::Bool(b) => {
            let idx = em.intern_const(Value::Bool(*b))?;
            em.op(Op::PushConst);
            em.u16(idx);
        }
        Expr::Str(s) => {
            let idx = em.intern_str(s.clone())?;
            em.op(Op::PushStr);
            em.u16(idx);
        }
        Expr::Var(name) => {
            let slot = *locals
                .get(name)
                .ok_or_else(|| format!("unknown variable '{name}'"))?;
            em.op(Op::Load);
            em.u8(slot);
        }
        Expr::Unary(UnOp::Not, inner) => {
            emit_expr(em, inner, locals, functions)?;
            em.op(Op::Not);
        }
        Expr::Unary(UnOp::Neg, inner) => {
            em.op(Op::PushI64);
            em.i64(0);
            emit_expr(em, inner, locals, functions)?;
            em.op(Op::Sub);
        }
        Expr::Binary(op, l, r) => {
            emit_expr(em, l, locals, functions)?;
            emit_expr(em, r, locals, functions)?;
            em.op(match op {
                BinOp::Add => Op::Add,
                BinOp::Sub => Op::Sub,
                BinOp::Mul => Op::Mul,
                BinOp::Eq => Op::Eq,
                BinOp::Ne => Op::Ne,
                BinOp::Lt => Op::Lt,
                BinOp::Le => Op::Le,
                BinOp::Gt => Op::Gt,
                BinOp::Ge => Op::Ge,
                BinOp::And => Op::And,
                BinOp::Or => Op::Or,
            });
        }
        Expr::Call(name, args) => {
            if name == "sha256" {
                if args.len() != 1 {
                    return Err("sha256() takes one argument".into());
                }
                emit_expr(em, &args[0], locals, functions)?;
                // Leave the value; callers compare hex via a helper entry.
                return Ok(());
            }
            if name == "sha256_eq" {
                if args.len() != 2 {
                    return Err("sha256_eq() takes two arguments".into());
                }
                emit_expr(em, &args[0], locals, functions)?;
                emit_expr(em, &args[1], locals, functions)?;
                em.op(Op::Sha256Eq);
                return Ok(());
            }
            let (offset, arity) = functions
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown function '{name}'"))?;
            if args.len() != arity as usize {
                return Err(format!(
                    "function '{name}' expects {arity} argument(s), got {}",
                    args.len()
                ));
            }
            for arg in args {
                emit_expr(em, arg, locals, functions)?;
            }
            em.op(Op::Call);
            em.u16(offset);
        }
    }
    Ok(())
}

fn emit_stmt(
    em: &mut Emitter,
    stmt: &Stmt,
    locals: &BTreeMap<String, u8>,
    functions: &BTreeMap<String, (u16, u8)>,
) -> Result<(), String> {
    match stmt {
        Stmt::Return(expr) => {
            emit_expr(em, expr, locals, functions)?;
            em.op(Op::Ret);
        }
        Stmt::Expr(expr) => {
            emit_expr(em, expr, locals, functions)?;
            em.op(Op::Pop);
        }
        Stmt::If(cond, then_body, else_body) => {
            emit_expr(em, cond, locals, functions)?;
            em.op(Op::Jz);
            let jz_at = em.code.len();
            em.u16(0);
            for s in then_body {
                emit_stmt(em, s, locals, functions)?;
            }
            em.op(Op::Jmp);
            let jmp_at = em.code.len();
            em.u16(0);
            let else_at = em.here()?;
            em.patch_u16(jz_at, else_at);
            for s in else_body {
                emit_stmt(em, s, locals, functions)?;
            }
            let end_at = em.here()?;
            em.patch_u16(jmp_at, end_at);
        }
    }
    Ok(())
}

/// Compile NREA VM DSL source into canonical (unmapped) bytecode.
pub fn compile_dsl(src: &str) -> Result<CompiledProgram, String> {
    let functions = parse_program(src)?;
    if functions.len() > 64 {
        return Err("too many functions (limit 64)".into());
    }
    for f in &functions {
        if f.params.len() > 8 {
            return Err(format!("function '{}' has more than 8 parameters", f.name));
        }
    }
    let mut em = Emitter::new();
    let mut entries = BTreeMap::new();
    let mut signatures: BTreeMap<String, (u16, u8)> = BTreeMap::new();
    // Measuring emit: instruction sizes do not depend on numeric call offsets.
    let mut measured = BTreeMap::new();
    for f in &functions {
        measured.insert(f.name.clone(), (em.here()?, f.params.len() as u8));
        emit_function(&mut em, f, &measured)?;
    }

    em = Emitter::new();
    for f in &functions {
        let offset = em.here()?;
        entries.insert(
            f.name.clone(),
            EntryPoint {
                offset,
                arity: f.params.len() as u8,
            },
        );
        signatures.insert(f.name.clone(), (offset, f.params.len() as u8));
        emit_function(&mut em, f, &signatures)?;
    }

    Ok(CompiledProgram {
        constants: em.constants,
        strings: em.strings,
        code: em.code,
        entries,
    })
}

fn emit_function(
    em: &mut Emitter,
    f: &Function,
    functions: &BTreeMap<String, (u16, u8)>,
) -> Result<(), String> {
    let mut locals = BTreeMap::new();
    for (i, p) in f.params.iter().enumerate() {
        locals.insert(p.clone(), i as u8);
        // Arguments are passed on the stack left-to-right; store into registers.
    }
    // Store args from stack into registers in reverse so first param is slot 0.
    for i in (0..f.params.len()).rev() {
        em.op(Op::Store);
        em.u8(i as u8);
    }
    em.op(Op::CheckIntegrity);
    em.op(Op::Opaque);
    for stmt in &f.body {
        emit_stmt(em, stmt, &locals, functions)?;
    }
    // Implicit return false if control falls off the end.
    let idx = em.intern_const(Value::Bool(false))?;
    em.op(Op::PushConst);
    em.u16(idx);
    em.op(Op::Ret);
    Ok(())
}

/// Assemble a simple textual bytecode listing (one instruction per line).
pub fn assemble(src: &str) -> Result<CompiledProgram, String> {
    let mut em = Emitter::new();
    let mut entries = BTreeMap::new();
    let mut labels: BTreeMap<String, u16> = BTreeMap::new();
    let mut pending: Vec<(usize, String)> = Vec::new();
    let mut current_entry: Option<(String, u8)> = None;

    for (lineno, raw) in src.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(".entry ") {
            let mut parts = rest.split_whitespace();
            let name = parts
                .next()
                .ok_or_else(|| format!("line {}: .entry needs a name", lineno + 1))?;
            let arity: u8 = parts
                .next()
                .unwrap_or("0")
                .parse()
                .map_err(|_| format!("line {}: invalid arity", lineno + 1))?;
            if let Some((prev, prev_arity)) = current_entry.take() {
                entries.insert(
                    prev,
                    EntryPoint {
                        offset: labels
                            .get(&format!("__end_{}", entries.len()))
                            .copied()
                            .unwrap_or(0),
                        arity: prev_arity,
                    },
                );
            }
            let offset = em.here()?;
            entries.insert(name.to_string(), EntryPoint { offset, arity });
            current_entry = Some((name.to_string(), arity));
            continue;
        }
        if let Some(label) = line.strip_suffix(':') {
            labels.insert(label.to_string(), em.here()?);
            continue;
        }
        let mut parts = line.split_whitespace();
        let mnemonic = parts
            .next()
            .ok_or_else(|| format!("line {}: empty", lineno + 1))?
            .to_ascii_lowercase();
        match mnemonic.as_str() {
            "nop" => em.op(Op::Nop),
            "halt" => em.op(Op::Halt),
            "push_i64" => {
                let n: i64 = parts
                    .next()
                    .ok_or_else(|| format!("line {}: push_i64 needs a value", lineno + 1))?
                    .parse()
                    .map_err(|_| format!("line {}: invalid integer", lineno + 1))?;
                em.op(Op::PushI64);
                em.i64(n);
            }
            "push_str" => {
                let s = line
                    .split_once(char::is_whitespace)
                    .map(|(_, r)| r.trim().trim_matches('"').to_string())
                    .ok_or_else(|| format!("line {}: push_str needs a string", lineno + 1))?;
                let idx = em.intern_str(s)?;
                em.op(Op::PushStr);
                em.u16(idx);
            }
            "load" | "store" => {
                let r: u8 = parts
                    .next()
                    .ok_or_else(|| format!("line {}: register required", lineno + 1))?
                    .parse()
                    .map_err(|_| format!("line {}: invalid register", lineno + 1))?;
                em.op(if mnemonic == "load" {
                    Op::Load
                } else {
                    Op::Store
                });
                em.u8(r);
            }
            "jmp" | "jz" | "jnz" | "call" => {
                let target = parts
                    .next()
                    .ok_or_else(|| format!("line {}: jump target required", lineno + 1))?;
                let op = match mnemonic.as_str() {
                    "jmp" => Op::Jmp,
                    "jz" => Op::Jz,
                    "jnz" => Op::Jnz,
                    _ => Op::Call,
                };
                em.op(op);
                if let Ok(addr) = target.parse::<u16>() {
                    em.u16(addr);
                } else {
                    pending.push((em.code.len(), target.to_string()));
                    em.u16(0);
                }
            }
            "add" => em.op(Op::Add),
            "sub" => em.op(Op::Sub),
            "mul" => em.op(Op::Mul),
            "eq" => em.op(Op::Eq),
            "ret" => em.op(Op::Ret),
            "dup" => em.op(Op::Dup),
            "pop" => em.op(Op::Pop),
            "sha256_eq" => em.op(Op::Sha256Eq),
            "check_integrity" => em.op(Op::CheckIntegrity),
            other => return Err(format!("line {}: unknown mnemonic '{other}'", lineno + 1)),
        }
    }
    let _ = current_entry;
    for (at, label) in pending {
        let addr = labels
            .get(&label)
            .copied()
            .ok_or_else(|| format!("unknown label '{label}'"))?;
        em.patch_u16(at, addr);
    }
    if entries.is_empty() {
        entries.insert(
            "main".into(),
            EntryPoint {
                offset: 0,
                arity: 0,
            },
        );
    }
    Ok(CompiledProgram {
        constants: em.constants,
        strings: em.strings,
        code: em.code,
        entries,
    })
}

/// Evaluate DSL with a direct interpreter used as the unprotected oracle.
pub fn eval_dsl(src: &str, entry: &str, args: &[Value]) -> Result<Value, String> {
    let functions = parse_program(src)?;
    let map: BTreeMap<_, _> = functions.iter().map(|f| (f.name.clone(), f)).collect();
    eval_call(&map, entry, args)
}

fn eval_call(
    functions: &BTreeMap<String, &Function>,
    name: &str,
    args: &[Value],
) -> Result<Value, String> {
    let f = functions
        .get(name)
        .ok_or_else(|| format!("unknown function '{name}'"))?;
    if f.params.len() != args.len() {
        return Err(format!(
            "function '{name}' expects {} argument(s)",
            f.params.len()
        ));
    }
    let mut locals = BTreeMap::new();
    for (p, a) in f.params.iter().zip(args.iter()) {
        locals.insert(p.clone(), a.clone());
    }
    eval_block(functions, &f.body, &mut locals)
}

fn eval_block(
    functions: &BTreeMap<String, &Function>,
    body: &[Stmt],
    locals: &mut BTreeMap<String, Value>,
) -> Result<Value, String> {
    for stmt in body {
        match stmt {
            Stmt::Return(expr) => return eval_expr(functions, expr, locals),
            Stmt::Expr(expr) => {
                let _ = eval_expr(functions, expr, locals)?;
            }
            Stmt::If(cond, then_body, else_body) => {
                if eval_expr(functions, cond, locals)?.truthy() {
                    let v = eval_block(functions, then_body, locals)?;
                    if then_body.iter().any(|s| matches!(s, Stmt::Return(_))) {
                        return Ok(v);
                    }
                } else {
                    let v = eval_block(functions, else_body, locals)?;
                    if else_body.iter().any(|s| matches!(s, Stmt::Return(_))) {
                        return Ok(v);
                    }
                }
            }
        }
    }
    Ok(Value::Bool(false))
}

fn eval_expr(
    functions: &BTreeMap<String, &Function>,
    expr: &Expr,
    locals: &BTreeMap<String, Value>,
) -> Result<Value, String> {
    Ok(match expr {
        Expr::Int(n) => Value::Int(*n),
        Expr::Bool(b) => Value::Bool(*b),
        Expr::Str(s) => Value::Str(s.clone()),
        Expr::Var(name) => locals
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown variable '{name}'"))?,
        Expr::Unary(UnOp::Not, inner) => {
            Value::Bool(!eval_expr(functions, inner, locals)?.truthy())
        }
        Expr::Unary(UnOp::Neg, inner) => {
            Value::Int(-eval_expr(functions, inner, locals)?.as_i64()?)
        }
        Expr::Binary(op, l, r) => {
            let lv = eval_expr(functions, l, locals)?;
            let rv = eval_expr(functions, r, locals)?;
            match op {
                BinOp::Add => Value::Int(lv.as_i64()? + rv.as_i64()?),
                BinOp::Sub => Value::Int(lv.as_i64()? - rv.as_i64()?),
                BinOp::Mul => Value::Int(lv.as_i64()? * rv.as_i64()?),
                BinOp::Eq => Value::Bool(crate::value::values_equal(&lv, &rv)),
                BinOp::Ne => Value::Bool(!crate::value::values_equal(&lv, &rv)),
                BinOp::Lt => Value::Bool(lv.as_i64()? < rv.as_i64()?),
                BinOp::Le => Value::Bool(lv.as_i64()? <= rv.as_i64()?),
                BinOp::Gt => Value::Bool(lv.as_i64()? > rv.as_i64()?),
                BinOp::Ge => Value::Bool(lv.as_i64()? >= rv.as_i64()?),
                BinOp::And => Value::Bool(lv.truthy() && rv.truthy()),
                BinOp::Or => Value::Bool(lv.truthy() || rv.truthy()),
            }
        }
        Expr::Call(name, args) => {
            let mut vals = Vec::new();
            for a in args {
                vals.push(eval_expr(functions, a, locals)?);
            }
            if name == "sha256" {
                if vals.len() != 1 {
                    return Err("sha256() takes one argument".into());
                }
                return Ok(Value::Str(vals[0].sha256_hex()));
            }
            if name == "sha256_eq" {
                if vals.len() != 2 {
                    return Err("sha256_eq() takes two arguments".into());
                }
                return Ok(Value::Bool(
                    vals[0].sha256_hex() == vals[1].as_str()?
                        || vals[0].sha256_hex() == vals[1].sha256_hex(),
                ));
            }
            eval_call(functions, name, &vals)?
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LICENSE: &str = r#"
        fn license_ok(key) {
            return key == "NREA-DEMO-LICENSE-KEY";
        }
        fn can_enter(score, lives) {
            return score >= 1000 && lives > 0;
        }
        fn auth_ok(token, expected) {
            return sha256_eq(token, expected);
        }
    "#;

    #[test]
    fn dsl_oracle_matches_expected_logic() {
        assert_eq!(
            eval_dsl(
                LICENSE,
                "license_ok",
                &[Value::Str("NREA-DEMO-LICENSE-KEY".into())]
            )
            .unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            eval_dsl(LICENSE, "license_ok", &[Value::Str("wrong".into())]).unwrap(),
            Value::Bool(false)
        );
        assert_eq!(
            eval_dsl(LICENSE, "can_enter", &[Value::Int(1000), Value::Int(1)]).unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            eval_dsl(LICENSE, "can_enter", &[Value::Int(10), Value::Int(1)]).unwrap(),
            Value::Bool(false)
        );
    }

    #[test]
    fn compiler_emits_entries_for_each_function() {
        let prog = compile_dsl(LICENSE).unwrap();
        assert!(prog.entries.contains_key("license_ok"));
        assert!(prog.entries.contains_key("can_enter"));
        assert!(prog.strings.iter().any(|s| s == "NREA-DEMO-LICENSE-KEY"));
        assert!(!prog.code.is_empty());
    }
}
