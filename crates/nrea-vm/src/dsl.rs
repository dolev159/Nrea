//! Parser and compiler for the NREA protected-logic language (`.nrea`).

use crate::ir::{intern_string, Function, Inst, Program};

#[derive(Debug, Clone)]
enum Token {
    Ident(String),
    Int(i64),
    Str(String),
    Fn,
    Const,
    Let,
    If,
    Else,
    While,
    Return,
    Memory,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Assign,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    Eof,
}

struct Lexer<'a> {
    src: &'a [u8],
    i: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src: src.as_bytes(),
            i: 0,
        }
    }

    fn peek(&self) -> u8 {
        *self.src.get(self.i).unwrap_or(&0)
    }

    fn bump(&mut self) -> u8 {
        let c = self.peek();
        if self.i < self.src.len() {
            self.i += 1;
        }
        c
    }

    fn skip(&mut self) {
        loop {
            while matches!(self.peek(), b' ' | b'\t' | b'\r' | b'\n') {
                self.bump();
            }
            if self.peek() == b'/' && self.src.get(self.i + 1) == Some(&b'/') {
                while self.peek() != 0 && self.peek() != b'\n' {
                    self.bump();
                }
                continue;
            }
            break;
        }
    }

    fn next(&mut self) -> Result<Token, String> {
        self.skip();
        let c = self.peek();
        if c == 0 {
            return Ok(Token::Eof);
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = self.i;
            self.bump();
            while self.peek().is_ascii_alphanumeric() || self.peek() == b'_' {
                self.bump();
            }
            let ident = std::str::from_utf8(&self.src[start..self.i])
                .map_err(|_| "invalid identifier encoding")?
                .to_string();
            return Ok(match ident.as_str() {
                "fn" => Token::Fn,
                "const" => Token::Const,
                "let" => Token::Let,
                "if" => Token::If,
                "else" => Token::Else,
                "while" => Token::While,
                "return" => Token::Return,
                "memory" => Token::Memory,
                _ => Token::Ident(ident),
            });
        }
        if c.is_ascii_digit()
            || (c == b'-' && self.src.get(self.i + 1).is_some_and(u8::is_ascii_digit))
        {
            let start = self.i;
            if c == b'-' {
                self.bump();
            }
            while self.peek().is_ascii_digit() {
                self.bump();
            }
            let text = std::str::from_utf8(&self.src[start..self.i]).map_err(|_| "invalid int")?;
            let value = text
                .parse::<i64>()
                .map_err(|_| format!("integer out of range: {text}"))?;
            return Ok(Token::Int(value));
        }
        if c == b'"' {
            self.bump();
            let mut out = String::new();
            loop {
                let ch = self.bump();
                match ch {
                    0 => return Err("unterminated string".into()),
                    b'"' => break,
                    b'\\' => {
                        let esc = self.bump();
                        out.push(match esc {
                            b'n' => '\n',
                            b't' => '\t',
                            b'"' => '"',
                            b'\\' => '\\',
                            _ => return Err("unsupported string escape".into()),
                        });
                    }
                    _ => out.push(ch as char),
                }
            }
            return Ok(Token::Str(out));
        }
        self.bump();
        Ok(match c {
            b'(' => Token::LParen,
            b')' => Token::RParen,
            b'{' => Token::LBrace,
            b'}' => Token::RBrace,
            b',' => Token::Comma,
            b';' => Token::Semi,
            b'+' => Token::Plus,
            b'-' => Token::Minus,
            b'*' => Token::Star,
            b'/' => Token::Slash,
            b'%' => Token::Percent,
            b'&' => Token::Amp,
            b'|' => Token::Pipe,
            b'^' => Token::Caret,
            b'~' => Token::Tilde,
            b'=' => {
                if self.peek() == b'=' {
                    self.bump();
                    Token::Eq
                } else {
                    Token::Assign
                }
            }
            b'!' => {
                if self.peek() == b'=' {
                    self.bump();
                    Token::Ne
                } else {
                    return Err("expected !=".into());
                }
            }
            b'<' => {
                if self.peek() == b'=' {
                    self.bump();
                    Token::Le
                } else if self.peek() == b'<' {
                    self.bump();
                    Token::Shl
                } else {
                    Token::Lt
                }
            }
            b'>' => {
                if self.peek() == b'=' {
                    self.bump();
                    Token::Ge
                } else if self.peek() == b'>' {
                    self.bump();
                    Token::Shr
                } else {
                    Token::Gt
                }
            }
            other => return Err(format!("unexpected character '{}'", other as char)),
        })
    }
}

struct Parser {
    tokens: Vec<Token>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.i).unwrap_or(&Token::Eof)
    }

    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if self.i < self.tokens.len() {
            self.i += 1;
        }
        t
    }

    fn eat(&mut self, expected: &Token) -> Result<(), String> {
        let got = self.bump();
        if std::mem::discriminant(&got) == std::mem::discriminant(expected) {
            Ok(())
        } else {
            Err(format!("expected {expected:?}, got {got:?}"))
        }
    }
}

#[derive(Clone)]
enum Expr {
    Int(i64),
    Str(String),
    Var(String),
    Call(String, Vec<Expr>),
    UnaryMinus(Box<Expr>),
    UnaryNot(Box<Expr>),
    Bin(Box<Expr>, BinOp, Box<Expr>),
}

#[derive(Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

enum Stmt {
    Let(String, Expr),
    Assign(String, Expr),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    While(Expr, Vec<Stmt>),
    Return(Expr),
    Expr(Expr),
}

struct FnAst {
    name: String,
    params: Vec<String>,
    body: Vec<Stmt>,
}

pub fn compile_dsl(source: &str) -> Result<Program, String> {
    let mut lexer = Lexer::new(source);
    let mut tokens = Vec::new();
    loop {
        let t = lexer.next()?;
        let done = matches!(t, Token::Eof);
        tokens.push(t);
        if done {
            break;
        }
    }
    let mut parser = Parser { tokens, i: 0 };
    let mut consts: Vec<(String, Expr)> = Vec::new();
    let mut functions = Vec::new();
    let mut memory_bytes = crate::opcode::DEFAULT_SCRATCH_BYTES;
    while !matches!(parser.peek(), Token::Eof) {
        match parser.peek() {
            Token::Memory => {
                parser.bump();
                memory_bytes = match parser.bump() {
                    Token::Int(v) if v > 0 => {
                        usize::try_from(v).map_err(|_| "memory size overflow")?
                    }
                    other => return Err(format!("expected memory size, got {other:?}")),
                };
                if memory_bytes > crate::opcode::MAX_SCRATCH_BYTES {
                    return Err("memory size exceeds the VM scratch limit".into());
                }
                eat_optional_semi(&mut parser);
            }
            Token::Const => {
                parser.bump();
                let name = match parser.bump() {
                    Token::Ident(n) => n,
                    other => return Err(format!("expected const name, got {other:?}")),
                };
                parser.eat(&Token::Assign)?;
                let expr = parse_expr(&mut parser)?;
                eat_optional_semi(&mut parser);
                consts.push((name, expr));
            }
            Token::Fn => functions.push(parse_fn(&mut parser)?),
            other => return Err(format!("expected fn, const, or memory, got {other:?}")),
        }
    }
    if functions.is_empty() {
        return Err("DSL module contains no functions".into());
    }
    let mut program = lower_program(&functions, &consts)?;
    program.memory = vec![0u8; memory_bytes];
    Ok(program)
}

fn parse_fn(parser: &mut Parser) -> Result<FnAst, String> {
    parser.eat(&Token::Fn)?;
    let name = match parser.bump() {
        Token::Ident(n) => n,
        other => return Err(format!("expected function name, got {other:?}")),
    };
    parser.eat(&Token::LParen)?;
    let mut params = Vec::new();
    if !matches!(parser.peek(), Token::RParen) {
        loop {
            match parser.bump() {
                Token::Ident(n) => params.push(n),
                other => return Err(format!("expected parameter, got {other:?}")),
            }
            if matches!(parser.peek(), Token::Comma) {
                parser.bump();
                continue;
            }
            break;
        }
    }
    parser.eat(&Token::RParen)?;
    parser.eat(&Token::LBrace)?;
    let body = parse_block(parser)?;
    Ok(FnAst { name, params, body })
}

fn parse_block(parser: &mut Parser) -> Result<Vec<Stmt>, String> {
    let mut body = Vec::new();
    while !matches!(parser.peek(), Token::RBrace | Token::Eof) {
        body.push(parse_stmt(parser)?);
    }
    parser.eat(&Token::RBrace)?;
    Ok(body)
}

fn parse_stmt(parser: &mut Parser) -> Result<Stmt, String> {
    match parser.peek() {
        Token::Let => {
            parser.bump();
            let name = match parser.bump() {
                Token::Ident(n) => n,
                other => return Err(format!("expected let name, got {other:?}")),
            };
            parser.eat(&Token::Assign)?;
            let expr = parse_expr(parser)?;
            eat_optional_semi(parser);
            Ok(Stmt::Let(name, expr))
        }
        Token::If => {
            parser.bump();
            let cond = parse_expr(parser)?;
            parser.eat(&Token::LBrace)?;
            let then_body = parse_block(parser)?;
            let else_body = if matches!(parser.peek(), Token::Else) {
                parser.bump();
                parser.eat(&Token::LBrace)?;
                parse_block(parser)?
            } else {
                Vec::new()
            };
            Ok(Stmt::If(cond, then_body, else_body))
        }
        Token::While => {
            parser.bump();
            let cond = parse_expr(parser)?;
            parser.eat(&Token::LBrace)?;
            let body = parse_block(parser)?;
            Ok(Stmt::While(cond, body))
        }
        Token::Return => {
            parser.bump();
            let expr = parse_expr(parser)?;
            eat_optional_semi(parser);
            Ok(Stmt::Return(expr))
        }
        Token::Ident(_) => {
            // assignment or expression statement
            if matches!(parser.tokens.get(parser.i + 1), Some(Token::Assign)) {
                let name = match parser.bump() {
                    Token::Ident(n) => n,
                    _ => unreachable!(),
                };
                parser.eat(&Token::Assign)?;
                let expr = parse_expr(parser)?;
                eat_optional_semi(parser);
                Ok(Stmt::Assign(name, expr))
            } else {
                let expr = parse_expr(parser)?;
                eat_optional_semi(parser);
                Ok(Stmt::Expr(expr))
            }
        }
        _ => {
            let expr = parse_expr(parser)?;
            eat_optional_semi(parser);
            Ok(Stmt::Expr(expr))
        }
    }
}

fn eat_optional_semi(parser: &mut Parser) {
    if matches!(parser.peek(), Token::Semi) {
        parser.bump();
    }
}

fn parse_expr(parser: &mut Parser) -> Result<Expr, String> {
    parse_cmp(parser)
}

fn parse_cmp(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_bitor(parser)?;
    loop {
        let op = match parser.peek() {
            Token::Eq => BinOp::Eq,
            Token::Ne => BinOp::Ne,
            Token::Lt => BinOp::Lt,
            Token::Gt => BinOp::Gt,
            Token::Le => BinOp::Le,
            Token::Ge => BinOp::Ge,
            _ => break,
        };
        parser.bump();
        let right = parse_bitor(parser)?;
        left = Expr::Bin(Box::new(left), op, Box::new(right));
    }
    Ok(left)
}

fn parse_bitor(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_bitxor(parser)?;
    while matches!(parser.peek(), Token::Pipe) {
        parser.bump();
        let right = parse_bitxor(parser)?;
        left = Expr::Bin(Box::new(left), BinOp::Or, Box::new(right));
    }
    Ok(left)
}

fn parse_bitxor(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_bitand(parser)?;
    while matches!(parser.peek(), Token::Caret) {
        parser.bump();
        let right = parse_bitand(parser)?;
        left = Expr::Bin(Box::new(left), BinOp::Xor, Box::new(right));
    }
    Ok(left)
}

fn parse_bitand(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_shift(parser)?;
    while matches!(parser.peek(), Token::Amp) {
        parser.bump();
        let right = parse_shift(parser)?;
        left = Expr::Bin(Box::new(left), BinOp::And, Box::new(right));
    }
    Ok(left)
}

fn parse_shift(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_add(parser)?;
    loop {
        let op = match parser.peek() {
            Token::Shl => BinOp::Shl,
            Token::Shr => BinOp::Shr,
            _ => break,
        };
        parser.bump();
        let right = parse_add(parser)?;
        left = Expr::Bin(Box::new(left), op, Box::new(right));
    }
    Ok(left)
}

fn parse_add(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_mul(parser)?;
    loop {
        let op = match parser.peek() {
            Token::Plus => BinOp::Add,
            Token::Minus => BinOp::Sub,
            _ => break,
        };
        parser.bump();
        let right = parse_mul(parser)?;
        left = Expr::Bin(Box::new(left), op, Box::new(right));
    }
    Ok(left)
}

fn parse_mul(parser: &mut Parser) -> Result<Expr, String> {
    let mut left = parse_unary(parser)?;
    loop {
        let op = match parser.peek() {
            Token::Star => BinOp::Mul,
            Token::Slash => BinOp::Div,
            Token::Percent => BinOp::Mod,
            _ => break,
        };
        parser.bump();
        let right = parse_unary(parser)?;
        left = Expr::Bin(Box::new(left), op, Box::new(right));
    }
    Ok(left)
}

fn parse_unary(parser: &mut Parser) -> Result<Expr, String> {
    if matches!(parser.peek(), Token::Minus) {
        parser.bump();
        return Ok(Expr::UnaryMinus(Box::new(parse_unary(parser)?)));
    }
    if matches!(parser.peek(), Token::Tilde) {
        parser.bump();
        return Ok(Expr::UnaryNot(Box::new(parse_unary(parser)?)));
    }
    parse_primary(parser)
}

fn parse_primary(parser: &mut Parser) -> Result<Expr, String> {
    match parser.bump() {
        Token::Int(v) => Ok(Expr::Int(v)),
        Token::Str(s) => Ok(Expr::Str(s)),
        Token::Ident(name) => {
            if matches!(parser.peek(), Token::LParen) {
                parser.bump();
                let mut args = Vec::new();
                if !matches!(parser.peek(), Token::RParen) {
                    loop {
                        args.push(parse_expr(parser)?);
                        if matches!(parser.peek(), Token::Comma) {
                            parser.bump();
                            continue;
                        }
                        break;
                    }
                }
                parser.eat(&Token::RParen)?;
                Ok(Expr::Call(name, args))
            } else {
                Ok(Expr::Var(name))
            }
        }
        Token::LParen => {
            let expr = parse_expr(parser)?;
            parser.eat(&Token::RParen)?;
            Ok(expr)
        }
        other => Err(format!("expected expression, got {other:?}")),
    }
}

fn lower_program(functions: &[FnAst], consts: &[(String, Expr)]) -> Result<Program, String> {
    let mut strings = Vec::new();
    let mut lowered = Vec::new();
    let names: Vec<String> = functions.iter().map(|f| f.name.clone()).collect();
    for f in functions {
        lowered.push(lower_fn(f, consts, &names, &mut strings)?);
    }
    Ok(Program {
        functions: lowered,
        strings,
        dispatch_tables: Vec::new(),
        memory: Vec::new(),
    })
}

fn lower_fn(
    f: &FnAst,
    consts: &[(String, Expr)],
    names: &[String],
    strings: &mut Vec<String>,
) -> Result<Function, String> {
    if f.params.len() > 16 {
        return Err("too many parameters".into());
    }
    let mut locals = f.params.clone();
    let mut code = vec![Inst::Enter(0), Inst::HostCheck];
    emit_stmts(&f.body, &mut locals, names, consts, strings, &mut code)?;
    code.push(Inst::PushI64(0));
    code.push(Inst::Ret);
    let nlocals = u8::try_from(locals.len()).map_err(|_| "too many locals")?;
    if let Some(Inst::Enter(slot)) = code.first_mut() {
        *slot = nlocals;
    }
    Ok(Function {
        name: f.name.clone(),
        arity: f.params.len() as u8,
        locals: nlocals,
        code,
    })
}

fn emit_stmts(
    stmts: &[Stmt],
    locals: &mut Vec<String>,
    names: &[String],
    consts: &[(String, Expr)],
    strings: &mut Vec<String>,
    code: &mut Vec<Inst>,
) -> Result<(), String> {
    for stmt in stmts {
        emit_stmt(stmt, locals, names, consts, strings, code)?;
    }
    Ok(())
}

fn emit_stmt(
    stmt: &Stmt,
    locals: &mut Vec<String>,
    names: &[String],
    consts: &[(String, Expr)],
    strings: &mut Vec<String>,
    code: &mut Vec<Inst>,
) -> Result<(), String> {
    match stmt {
        Stmt::Let(name, expr) => {
            emit_expr(expr, locals, names, consts, strings, code)?;
            let idx = local_index(locals, name, true)?;
            code.push(Inst::StoreLocal(idx));
        }
        Stmt::Assign(name, expr) => {
            emit_expr(expr, locals, names, consts, strings, code)?;
            let idx = local_index(locals, name, false)?;
            code.push(Inst::StoreLocal(idx));
        }
        Stmt::If(cond, then_body, else_body) => {
            emit_expr(cond, locals, names, consts, strings, code)?;
            let jz_at = code.len();
            code.push(Inst::Jz(0));
            emit_stmts(then_body, locals, names, consts, strings, code)?;
            let jmp_at = code.len();
            code.push(Inst::Jmp(0));
            let else_pc = code.len();
            emit_stmts(else_body, locals, names, consts, strings, code)?;
            let end_pc = code.len();
            code[jz_at] = Inst::Jz(else_pc);
            code[jmp_at] = Inst::Jmp(end_pc);
        }
        Stmt::While(cond, body) => {
            let start = code.len();
            emit_expr(cond, locals, names, consts, strings, code)?;
            let jz_at = code.len();
            code.push(Inst::Jz(0));
            emit_stmts(body, locals, names, consts, strings, code)?;
            code.push(Inst::Jmp(start));
            let end = code.len();
            code[jz_at] = Inst::Jz(end);
        }
        Stmt::Return(expr) => {
            emit_expr(expr, locals, names, consts, strings, code)?;
            code.push(Inst::Ret);
        }
        Stmt::Expr(expr) => {
            emit_expr(expr, locals, names, consts, strings, code)?;
            code.push(Inst::Pop);
        }
    }
    Ok(())
}

fn emit_expr(
    expr: &Expr,
    locals: &mut Vec<String>,
    names: &[String],
    consts: &[(String, Expr)],
    strings: &mut Vec<String>,
    code: &mut Vec<Inst>,
) -> Result<(), String> {
    match expr {
        Expr::Int(v) => code.push(Inst::PushI64(*v)),
        Expr::Str(s) => code.push(Inst::PushStr(intern_string(strings, s))),
        Expr::Var(name) => {
            if let Some(i) = locals.iter().position(|n| n == name) {
                code.push(Inst::LoadLocal(i as u8));
            } else if let Some((_, cexpr)) = consts.iter().find(|(n, _)| n == name) {
                emit_expr(cexpr, locals, names, consts, strings, code)?;
            } else {
                return Err(format!("unknown variable '{name}'"));
            }
        }
        Expr::Call(name, args) => {
            if emit_memory_builtin(name, args, locals, names, consts, strings, code)? {
                return Ok(());
            }
            let idx = names
                .iter()
                .position(|n| n == name)
                .ok_or_else(|| format!("unknown function '{name}'"))?;
            for arg in args {
                emit_expr(arg, locals, names, consts, strings, code)?;
            }
            code.push(Inst::Call(idx as u16));
        }
        Expr::UnaryMinus(inner) => {
            code.push(Inst::PushI64(0));
            emit_expr(inner, locals, names, consts, strings, code)?;
            code.push(Inst::Sub);
        }
        Expr::UnaryNot(inner) => {
            emit_expr(inner, locals, names, consts, strings, code)?;
            code.push(Inst::Not);
        }
        Expr::Bin(l, op, r) => {
            emit_expr(l, locals, names, consts, strings, code)?;
            emit_expr(r, locals, names, consts, strings, code)?;
            code.push(match op {
                BinOp::Add => Inst::Add,
                BinOp::Sub => Inst::Sub,
                BinOp::Mul => Inst::Mul,
                BinOp::Div => Inst::Div,
                BinOp::Mod => Inst::Mod,
                BinOp::Eq => Inst::Eq,
                BinOp::Ne => Inst::Ne,
                BinOp::Lt => Inst::Lt,
                BinOp::Gt => Inst::Gt,
                BinOp::Le => Inst::Le,
                BinOp::Ge => Inst::Ge,
                BinOp::And => Inst::And,
                BinOp::Or => Inst::Or,
                BinOp::Xor => Inst::Xor,
                BinOp::Shl => Inst::Shl,
                BinOp::Shr => Inst::ShrS,
            });
        }
    }
    Ok(())
}

fn emit_memory_builtin(
    name: &str,
    args: &[Expr],
    locals: &mut Vec<String>,
    names: &[String],
    consts: &[(String, Expr)],
    strings: &mut Vec<String>,
    code: &mut Vec<Inst>,
) -> Result<bool, String> {
    let expect = |n: usize| -> Result<(), String> {
        if args.len() != n {
            Err(format!("{name} expects {n} argument(s)"))
        } else {
            Ok(())
        }
    };
    match name {
        "mem_len" => {
            expect(0)?;
            code.push(Inst::MemSize);
        }
        "mem_grow" => {
            expect(1)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            code.push(Inst::MemGrow);
        }
        "mem_load8" => {
            expect(1)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            code.push(Inst::Load8);
        }
        "mem_store8" => {
            expect(2)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            emit_expr(&args[1], locals, names, consts, strings, code)?;
            code.push(Inst::Store8);
            code.push(Inst::PushI64(0));
        }
        "mem_load32" => {
            expect(1)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            code.push(Inst::Load32);
        }
        "mem_store32" => {
            expect(2)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            emit_expr(&args[1], locals, names, consts, strings, code)?;
            code.push(Inst::Store32);
            code.push(Inst::PushI64(0));
        }
        "mem_load64" => {
            expect(1)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            code.push(Inst::Load64);
        }
        "mem_store64" => {
            expect(2)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            emit_expr(&args[1], locals, names, consts, strings, code)?;
            code.push(Inst::Store64);
            code.push(Inst::PushI64(0));
        }
        "mem_copy" => {
            expect(3)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            emit_expr(&args[1], locals, names, consts, strings, code)?;
            emit_expr(&args[2], locals, names, consts, strings, code)?;
            code.push(Inst::MemCopy);
            code.push(Inst::PushI64(0));
        }
        "mem_fill" => {
            expect(3)?;
            emit_expr(&args[0], locals, names, consts, strings, code)?;
            emit_expr(&args[1], locals, names, consts, strings, code)?;
            emit_expr(&args[2], locals, names, consts, strings, code)?;
            code.push(Inst::MemFill);
            code.push(Inst::PushI64(0));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn local_index(locals: &mut Vec<String>, name: &str, create: bool) -> Result<u8, String> {
    if let Some(i) = locals.iter().position(|n| n == name) {
        return Ok(i as u8);
    }
    if !create {
        return Err(format!("assignment to unknown local '{name}'"));
    }
    if locals.len() >= 255 {
        return Err("too many locals".into());
    }
    locals.push(name.to_string());
    Ok((locals.len() - 1) as u8)
}
