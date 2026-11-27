//! syn-based AST analysis of a single Rust source file.

use super::{AnchorField, AnchorRealloc, FileFacts, Loc, SourceFile};
use crate::finding::Finding;
use crate::rules::Severity;
use proc_macro2::Span;
use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{Expr, Lit, Type};

const STACK_START: u64 = 0x2_0000_0000; // MM_STACK_START
const INPUT_START: u64 = 0x4_0000_0000; // MM_INPUT_START

const RAW_SYSCALLS: &[&str] = &["sol_memcpy_", "sol_memmove_", "sol_memset_", "sol_memcmp_"];
const PTR_COPY_FNS: &[&str] = &[
    "copy_nonoverlapping",
    "copy",
    "write_bytes",
    "swap_nonoverlapping",
];
const PTR_COPY_METHODS: &[&str] = &[
    "copy_from",
    "copy_to",
    "copy_from_nonoverlapping",
    "copy_to_nonoverlapping",
    "write_bytes",
];
const BACKWARD_PTR_METHODS: &[&str] = &["sub", "wrapping_sub", "byte_sub", "wrapping_byte_sub"];
const SIGNED_PTR_METHODS: &[&str] = &[
    "offset",
    "wrapping_offset",
    "byte_offset",
    "wrapping_byte_offset",
];
const ANCHOR_TYPED: &[&str] = &[
    "Account",
    "InterfaceAccount",
    "AccountLoader",
    "LazyAccount",
    "Migration",
];
const REASSIGN_FNS: &[&str] = &["assign", "assign_with_seed", "delegate_account", "delegate"];

#[derive(Default)]
struct FnCtx {
    has_len_check: bool,
    has_writable_check: bool,
    has_owner_check: bool,
    is_anchor_handler: bool,
    anchor_ctx: Option<String>,
    mut_borrows: Vec<(usize, usize)>,
}

pub fn analyze(file: &SourceFile, ast: &syn::File) -> FileFacts {
    let mut v = V {
        file,
        facts: FileFacts::default(),
        unsafe_depth: 0,
        fns: Vec::new(),
    };
    v.visit_file(ast);
    v.facts
}

struct V<'a> {
    file: &'a SourceFile,
    facts: FileFacts,
    unsafe_depth: usize,
    fns: Vec<FnCtx>,
}

fn toks<T: ToTokens>(t: &T) -> String {
    t.to_token_stream().to_string()
}

fn path_last(e: &Expr) -> Option<(String, String)> {
    if let Expr::Path(p) = e {
        let full = p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        let last = p.path.segments.last()?.ident.to_string();
        return Some((last, full));
    }
    None
}

fn looks_like_pointer_expr(e: &Expr) -> bool {
    let s = toks(e);
    s.contains("as_ptr")
        || s.contains("as_mut_ptr")
        || s.contains("* const")
        || s.contains("* mut")
        || s.split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|w| w.contains("ptr"))
}

fn is_byte_type(t: &Type) -> bool {
    let s = toks(t).replace(' ', "");
    matches!(
        s.as_str(),
        "u8" | "i8" | "c_void" | "core::ffi::c_void" | "std::ffi::c_void" | "_" | "libc::c_void"
    )
}

/// `ctx : Context < 'a , 'b , 'c , 'info , Delegate < 'info > >` -> "Delegate".
fn anchor_ctx_name(sig: &str) -> Option<String> {
    let start = sig.find("Context <")? + "Context <".len();
    let rest = &sig[start..];
    rest.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\''))
        .find(|w| !w.is_empty() && !w.starts_with('\''))
        .map(str::to_string)
}

fn neg_literal(e: &Expr) -> bool {
    matches!(e, Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)))
}

impl<'a> V<'a> {
    fn loc(&self, span: Span) -> (usize, usize) {
        let lc = span.start();
        (lc.line, lc.column + 1)
    }

    fn push(&mut self, rule: &str, sev: Option<Severity>, span: Span, msg: impl Into<String>) {
        let (line, col) = self.loc(span);
        self.push_at(rule, sev, line, col, msg);
    }

    fn push_at(
        &mut self,
        rule: &str,
        sev: Option<Severity>,
        line: usize,
        col: usize,
        msg: impl Into<String>,
    ) {
        if self.file.suppressed(rule, line) {
            return;
        }
        let f = Finding::new(rule, sev, self.file.display.clone(), msg, "ast")
            .at(line, col)
            .with_snippet(self.file.snippet(line));
        self.facts.findings.push(f);
    }

    fn enter_fn(&mut self, body_tokens: String, sig_tokens: String) {
        let b = &body_tokens;
        self.fns.push(FnCtx {
            has_len_check: b.contains("len ()")
                || b.contains("data_len")
                || b.contains("data_is_empty")
                || b.contains("size_of")
                || b.contains("LEN"),
            has_writable_check: b.contains("is_writable"),
            has_owner_check: b.contains("owner") || b.contains("is_owned_by"),
            is_anchor_handler: sig_tokens.contains("Context <"),
            anchor_ctx: anchor_ctx_name(&sig_tokens),
            mut_borrows: Vec::new(),
        });
    }

    fn exit_fn(&mut self) {
        if let Some(ctx) = self.fns.pop() {
            if !ctx.is_anchor_handler && !ctx.has_writable_check && !ctx.has_owner_check {
                for (line, col) in ctx.mut_borrows {
                    self.push_at(
                        "DM008",
                        None,
                        line,
                        col,
                        "mutable account-data borrow in a function with no is_writable/owner check",
                    );
                }
            }
        }
    }

    fn len_checked(&self) -> bool {
        self.fns.last().map(|f| f.has_len_check).unwrap_or(false)
    }

    fn cast_severity(&self) -> (Severity, &'static str) {
        if self.len_checked() {
            (Severity::Medium, "length check present in this function; verify it precedes the access and covers the full struct size")
        } else {
            (
                Severity::High,
                "no length check (len()/data_len()/size_of) found in this function",
            )
        }
    }

    fn check_anchor_struct(&mut self, s: &syn::ItemStruct) {
        let is_accounts = s
            .attrs
            .iter()
            .any(|a| a.path().is_ident("derive") && toks(a).contains("Accounts"));
        if !is_accounts {
            return;
        }
        for field in &s.fields {
            let mut is_mut = false;
            let mut realloc: Option<(usize, usize, Option<bool>)> = None;
            for a in &field.attrs {
                if !a.path().is_ident("account") {
                    continue;
                }
                let t = toks(a);
                let words: Vec<&str> = t
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|w| !w.is_empty())
                    .collect();
                if words.contains(&"mut") {
                    is_mut = true;
                }
                let compact = t.replace(' ', "");
                if compact.contains("realloc=") {
                    let zero = if compact.contains("realloc::zero=true") {
                        Some(true)
                    } else if compact.contains("realloc::zero=false") {
                        Some(false)
                    } else {
                        None
                    };
                    let (l, c) = self.loc(a.pound_token.span);
                    realloc = Some((l, c, zero));
                }
            }
            let ident = field
                .ident
                .as_ref()
                .map(|i| i.to_string())
                .unwrap_or_default();
            if let Some((line, col, zero)) = realloc {
                self.facts.anchor_reallocs.push(AnchorRealloc {
                    loc: Loc {
                        file: self.file.display.clone(),
                        line,
                        col,
                        snippet: self.file.snippet(line),
                    },
                    field: ident.clone(),
                    zero,
                });
            }
            if is_mut {
                let ty = toks(&field.ty).replace(' ', "");
                let base = ty
                    .trim_start_matches("Box<")
                    .trim_start_matches("Option<")
                    .trim_start_matches("Box<");
                let head = base.split('<').next().unwrap_or("");
                let head = head.rsplit("::").next().unwrap_or(head);
                if ANCHOR_TYPED.contains(&head) {
                    let (line, col) = self.loc(
                        field
                            .ident
                            .as_ref()
                            .map(|i| i.span())
                            .unwrap_or_else(Span::call_site),
                    );
                    self.facts.anchor_mut_fields.push(AnchorField {
                        struct_name: s.ident.to_string(),
                        loc: Loc {
                            file: self.file.display.clone(),
                            line,
                            col,
                            snippet: self.file.snippet(line),
                        },
                        field: ident,
                        ty: head.to_string(),
                    });
                }
            }
        }
    }

    fn record_reassign(&mut self, name: &str, span: Span) {
        if REASSIGN_FNS.contains(&name) {
            let (line, col) = self.loc(span);
            let ctx = self.fns.iter().rev().find_map(|f| f.anchor_ctx.clone());
            self.facts.reassign_calls.push((
                Loc {
                    file: self.file.display.clone(),
                    line,
                    col,
                    snippet: self.file.snippet(line),
                },
                ctx,
            ));
        }
    }
}

impl<'a, 'ast> Visit<'ast> for V<'a> {
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if f.sig.unsafety.is_some() {
            self.push(
                "DM014",
                None,
                f.sig.fn_token.span,
                format!("unsafe fn `{}`", f.sig.ident),
            );
            self.unsafe_depth += 1;
        }
        self.enter_fn(toks(&f.block), toks(&f.sig));
        visit::visit_item_fn(self, f);
        self.exit_fn();
        if f.sig.unsafety.is_some() {
            self.unsafe_depth -= 1;
        }
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if f.sig.unsafety.is_some() {
            self.push(
                "DM014",
                None,
                f.sig.fn_token.span,
                format!("unsafe fn `{}`", f.sig.ident),
            );
            self.unsafe_depth += 1;
        }
        self.enter_fn(toks(&f.block), toks(&f.sig));
        visit::visit_impl_item_fn(self, f);
        self.exit_fn();
        if f.sig.unsafety.is_some() {
            self.unsafe_depth -= 1;
        }
    }

    fn visit_expr_unsafe(&mut self, u: &'ast syn::ExprUnsafe) {
        self.push("DM014", None, u.unsafe_token.span, "unsafe block");
        self.unsafe_depth += 1;
        visit::visit_expr_unsafe(self, u);
        self.unsafe_depth -= 1;
    }

    fn visit_item_struct(&mut self, s: &'ast syn::ItemStruct) {
        self.check_anchor_struct(s);
        visit::visit_item_struct(self, s);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
        let name = mc.method.to_string();
        let span = mc.method.span();
        match name.as_str() {
            "realloc" if mc.args.len() == 2 => {
                let zero_arg = mc.args.iter().nth(1).unwrap();
                let (l, c) = self.loc(span);
                self.facts.realloc_calls.push(Loc {
                    file: self.file.display.clone(),
                    line: l,
                    col: c,
                    snippet: self.file.snippet(l),
                });
                if matches!(zero_arg, Expr::Lit(syn::ExprLit { lit: Lit::Bool(b), .. }) if !b.value)
                {
                    self.push(
                        "DM001",
                        None,
                        span,
                        "realloc(new_len, false): grown bytes are not zero-initialized",
                    );
                } else {
                    self.push(
                        "DM002",
                        None,
                        span,
                        "AccountInfo::realloc is deprecated/removed; use resize",
                    );
                }
            }
            m if BACKWARD_PTR_METHODS.contains(&m) && looks_like_pointer_expr(&mc.receiver) => {
                self.push("DM004", None, span, format!("pointer `.{m}(..)` walks backwards from a data pointer (e.g. into the 8-byte length field / account metadata)"));
            }
            m if SIGNED_PTR_METHODS.contains(&m)
                && mc.args.first().map(neg_literal).unwrap_or(false) =>
            {
                self.push(
                    "DM004",
                    None,
                    span,
                    format!("pointer `.{m}(-n)` walks backwards across a region boundary"),
                );
            }
            m if PTR_COPY_METHODS.contains(&m) && self.unsafe_depth > 0 => {
                self.push(
                    "DM005",
                    None,
                    span,
                    format!(
                        "raw pointer `.{m}(..)`: make sure the copy stays inside one memory region"
                    ),
                );
            }
            "read_unaligned" | "read_volatile" => {
                let (sev, why) = self.cast_severity();
                self.push(
                    "DM006",
                    Some(sev),
                    span,
                    format!("raw `.{name}()` of account bytes: {why}"),
                );
            }
            "read"
                if mc.args.is_empty()
                    && looks_like_pointer_expr(&mc.receiver)
                    && self.unsafe_depth > 0 =>
            {
                let (sev, why) = self.cast_severity();
                self.push(
                    "DM006",
                    Some(sev),
                    span,
                    format!("raw pointer `.read()`: {why}"),
                );
            }
            "get_unchecked" | "get_unchecked_mut" => {
                self.push(
                    "DM007",
                    None,
                    span,
                    format!("`.{name}(..)` skips bounds checks"),
                );
            }
            "try_borrow_mut_data"
            | "borrow_mut_data"
            | "borrow_mut_data_unchecked"
            | "try_borrow_mut_data_unchecked" => {
                let lc = self.loc(span);
                if let Some(ctx) = self.fns.last_mut() {
                    ctx.mut_borrows.push(lc);
                }
            }
            "borrow_mut" if toks(&mc.receiver).ends_with(". data") => {
                let lc = self.loc(span);
                if let Some(ctx) = self.fns.last_mut() {
                    ctx.mut_borrows.push(lc);
                }
            }
            _ => {}
        }
        self.record_reassign(&name, span);
        visit::visit_expr_method_call(self, mc);
    }

    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let Some((last, full)) = path_last(&c.func) {
            let span = match &*c.func {
                Expr::Path(p) => p
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.span())
                    .unwrap_or_else(Span::call_site),
                _ => Span::call_site(),
            };
            let is_ptr_path = full.contains("ptr::") || full == last;
            if RAW_SYSCALLS.contains(&last.as_str()) {
                self.push(
                    "DM005",
                    None,
                    span,
                    format!("raw syscall `{last}`: one call must not span two memory regions"),
                );
            } else if PTR_COPY_FNS.contains(&last.as_str()) && full.contains("ptr::") {
                self.push(
                    "DM005",
                    None,
                    span,
                    format!(
                        "`{full}`: make sure source and destination each stay inside one region"
                    ),
                );
            } else if last == "copy_nonoverlapping" && is_ptr_path {
                self.push(
                    "DM005",
                    None,
                    span,
                    format!(
                        "`{last}`: make sure source and destination each stay inside one region"
                    ),
                );
            } else if last == "transmute" || last == "transmute_copy" {
                let (sev, why) = self.cast_severity();
                self.push(
                    "DM006",
                    Some(sev),
                    span,
                    format!("`{last}` on bytes: {why}"),
                );
            } else if last == "from_raw_parts" || last == "from_raw_parts_mut" {
                let (sev, why) = self.cast_severity();
                self.push(
                    "DM006",
                    Some(sev),
                    span,
                    format!("`{last}` builds a slice with an unchecked length: {why}"),
                );
            } else if (last == "read_unaligned" || last == "read") && full.contains("ptr::") {
                let (sev, why) = self.cast_severity();
                self.push("DM006", Some(sev), span, format!("`{full}`: {why}"));
            }
            self.record_reassign(&last, span);
        }
        visit::visit_expr_call(self, c);
    }

    fn visit_expr_cast(&mut self, c: &'ast syn::ExprCast) {
        let span = c.as_token.span;
        match &*c.ty {
            Type::Ptr(p) if !is_byte_type(&p.elem) && looks_like_pointer_expr(&c.expr) => {
                let (sev, why) = self.cast_severity();
                self.push(
                    "DM006",
                    Some(sev),
                    span,
                    format!(
                        "raw cast of bytes to `{}`: {why}",
                        toks(&*c.ty).replace("* ", "*")
                    ),
                );
            }
            Type::Path(tp) if matches!(toks(tp).as_str(), "usize" | "u64") => {
                // `&local as *const _ as usize` or `addr_of!(x) as usize`: absolute stack address math.
                let inner = toks(&c.expr);
                let refers_local = match &*c.expr {
                    Expr::Cast(ic) => {
                        matches!(*ic.expr, Expr::Reference(_))
                            || toks(&ic.expr).starts_with("addr_of")
                    }
                    Expr::Macro(m) => m
                        .mac
                        .path
                        .segments
                        .last()
                        .map(|s| s.ident.to_string().starts_with("addr_of"))
                        .unwrap_or(false),
                    _ => false,
                };
                if refers_local || inner.starts_with("addr_of") {
                    self.push("DM012", None, span, "address of a local converted to an integer: absolute stack addresses change when stack frame gaps are removed");
                }
            }
            _ => {}
        }
        visit::visit_expr_cast(self, c);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        if let Some(seg) = m.path.segments.last() {
            let n = seg.ident.to_string();
            if n == "asm" || n == "global_asm" || n == "naked_asm" {
                self.push("DM012", None, seg.ident.span(), format!("inline `{n}!`: may depend on stack frame layout (gaps removed, sBPFv0 frame bump 8 KiB -> 4 KiB)"));
            }
        }
        visit::visit_macro(self, m);
    }

    fn visit_lit_int(&mut self, l: &'ast syn::LitInt) {
        if let Ok(v) = l.base10_parse::<u64>() {
            if v == STACK_START {
                self.push("DM012", None, l.span(), "hard-coded stack start address 0x200000000: stack layout changes when frame gaps are removed");
            } else if v == INPUT_START {
                self.push(
                    "DM013",
                    None,
                    l.span(),
                    "hard-coded input region address 0x400000000: hand-written input parsing",
                );
            }
        }
        visit::visit_lit_int(self, l);
    }

    fn visit_path(&mut self, p: &'ast syn::Path) {
        if let Some(seg) = p.segments.last() {
            let n = seg.ident.to_string();
            match n.as_str() {
                "MM_STACK_START" => self.push("DM012", None, seg.ident.span(), "MM_STACK_START used: absolute stack addressing"),
                "MM_INPUT_START" => self.push("DM013", None, seg.ident.span(), "MM_INPUT_START used: hand-written input parsing"),
                "MAX_PERMITTED_DATA_INCREASE" if self.unsafe_depth > 0 => self.push(
                    "DM013",
                    None,
                    seg.ident.span(),
                    "MAX_PERMITTED_DATA_INCREASE in unsafe code: reads into realloc padding beyond data_len now fail",
                ),
                _ => {}
            }
        }
        visit::visit_path(self, p);
    }
}
