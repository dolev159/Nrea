//! Restricted JavaScript subset compiler for license and game-rule functions.
//!
//! Supported form:
//! ```text
//! // nrea-vm
//! function name(a, b) {
//!   if (a === 1) { return 1; }
//!   return 0;
//! }
//! ```

use crate::dsl;
use crate::ir::Program;

pub fn looks_like_vm_js(source: &str) -> bool {
    source
        .lines()
        .take(8)
        .any(|line| line.trim() == "// nrea-vm" || line.trim() == "/* nrea-vm */")
}

pub fn compile_js(source: &str) -> Result<Program, String> {
    let dsl_src = js_to_dsl(source)?;
    dsl::compile_dsl(&dsl_src)
}

fn js_to_dsl(source: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = source.chars().peekable();
    // Strip comments and rewrite JS tokens into the DSL surface.
    let mut buf = String::new();
    while let Some(c) = chars.next() {
        if c == '/' {
            match chars.peek() {
                Some('/') => {
                    chars.next();
                    for d in chars.by_ref() {
                        if d == '\n' {
                            buf.push('\n');
                            break;
                        }
                    }
                    continue;
                }
                Some('*') => {
                    chars.next();
                    let mut prev = '\0';
                    for d in chars.by_ref() {
                        if prev == '*' && d == '/' {
                            break;
                        }
                        prev = d;
                    }
                    continue;
                }
                _ => {}
            }
        }
        buf.push(c);
    }
    let rewritten = buf
        .replace("===", "==")
        .replace("!==", "!=")
        .replace("function ", "fn ")
        .replace("var ", "let ");
    // Drop `fn name(...) {` bodies stay; reject unsupported keywords.
    for kw in [
        "=>", "async ", "await ", "class ", "import ", "export ", "new ", "try ", "throw ",
        "typeof ",
    ] {
        if rewritten.contains(kw) {
            return Err(format!(
                "JS virtualizer subset does not support '{kw}' — compile a restricted license/game-rule function"
            ));
        }
    }
    // Convert `fn name(a, b)` parameter lists: JS allows no types, same as DSL.
    // Convert `return x` without requiring rewrite; DSL needs semicolons which JS subset requires.
    out.push_str(&rewritten);
    if !out.contains("fn ") {
        return Err("JS module has no function declarations".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{eval_program, Value};

    #[test]
    fn compiles_license_function() {
        let src = r#"
// nrea-vm
function checkLicense(code) {
  if (code === 424242) {
    return 1;
  }
  return 0;
}
"#;
        let program = compile_js(src).expect("compile js");
        let ok = eval_program(&program, "checkLicense", &[Value::I64(424242)]).unwrap();
        let bad = eval_program(&program, "checkLicense", &[Value::I64(1)]).unwrap();
        assert_eq!(ok, Value::I64(1));
        assert_eq!(bad, Value::I64(0));
    }
}
