use super::*;

fn scan(src: &str) -> Report {
    scan_source_text(
        "t.rs",
        src,
        &DepVersions::default(),
        &ScanOptions::default(),
    )
}
fn scan_with(src: &str, anchor: Option<&str>, pino: Option<&str>) -> Report {
    scan_source_text(
        "t.rs",
        src,
        &DepVersions::from_strs(anchor, pino),
        &ScanOptions::default(),
    )
}
fn ids(r: &Report) -> Vec<&'static str> {
    r.findings.iter().map(|f| f.rule_id).collect()
}

#[test]
fn realloc_false_is_dm001_true_is_dm002() {
    let r = scan(
        "fn f(a: &AccountInfo) { a.realloc(100, false).unwrap(); a.realloc(200, true).unwrap(); }",
    );
    assert!(ids(&r).contains(&"DM001"));
    assert!(ids(&r).contains(&"DM002"));
}

#[test]
fn resize_is_clean() {
    let r = scan("fn f(a: &AccountInfo) -> ProgramResult { if a.data_len() < 8 { return Err(E); } a.resize(100)?; Ok(()) }");
    assert!(r.findings.is_empty(), "{:?}", ids(&r));
}

#[test]
fn guide_cross_region_example_is_dm004_and_dm005() {
    let src = r#"
fn f(account: &AccountInfo) -> ProgramResult {
    let data = account.try_borrow_data()?;
    let mut header = [0u8; 40];
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr().sub(8), header.as_mut_ptr(), 40);
    }
    Ok(())
}"#;
    let r = scan(src);
    let i = ids(&r);
    assert!(i.contains(&"DM004"), "{i:?}");
    assert!(i.contains(&"DM005"), "{i:?}");
    assert!(i.contains(&"DM014"), "{i:?}");
    let f = r.findings.iter().find(|f| f.rule_id == "DM004").unwrap();
    assert_eq!(f.line, Some(6));
}

#[test]
fn unchecked_cast_high_checked_medium() {
    let unchecked = "struct S{a:u64} fn f(d: &[u8]) -> u64 { let s = unsafe { &*(d.as_ptr() as *const S) }; s.a }";
    let r = scan(unchecked);
    let f = r.findings.iter().find(|f| f.rule_id == "DM006").unwrap();
    assert_eq!(f.severity, Severity::High);

    let checked = "struct S{a:u64} fn f(d: &[u8]) -> Option<u64> { if d.len() < core::mem::size_of::<S>() { return None; } let s = unsafe { &*(d.as_ptr() as *const S) }; Some(s.a) }";
    let r = scan(checked);
    let f = r.findings.iter().find(|f| f.rule_id == "DM006").unwrap();
    assert_eq!(f.severity, Severity::Medium);
}

#[test]
fn byte_ptr_cast_is_not_dm006() {
    let r = scan("fn f(d: &[u8]) { let p = d.as_ptr() as *const u8; let _ = p; }");
    assert!(!ids(&r).contains(&"DM006"));
}

#[test]
fn stack_rules() {
    let r = scan("fn f() { let x = 5u64; let a = &x as *const u64 as usize; let b = 0x200000000u64; let _ = (a, b); }");
    let n = r.findings.iter().filter(|f| f.rule_id == "DM012").count();
    assert_eq!(n, 2, "{:?}", ids(&r));
}

#[test]
fn input_layout_rule() {
    let r = scan("const INPUT: u64 = 0x400000000; fn f() { unsafe { let _ = MAX_PERMITTED_DATA_INCREASE; } }");
    assert_eq!(
        r.findings.iter().filter(|f| f.rule_id == "DM013").count(),
        2
    );
}

#[test]
fn dm008_only_without_checks() {
    let bad = scan("fn f(a: &AccountInfo) -> ProgramResult { let mut d = a.try_borrow_mut_data()?; d[0] = 1; Ok(()) }");
    assert!(ids(&bad).contains(&"DM008"));
    let ok = scan("fn f(a: &AccountInfo, p: &Pubkey) -> ProgramResult { if !a.is_writable || a.owner != p { return Err(E); } let mut d = a.try_borrow_mut_data()?; d[0] = 1; Ok(()) }");
    assert!(!ids(&ok).contains(&"DM008"));
}

const ANCHOR_SRC: &str = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Delegate<'info> {
    #[account(mut, seeds = [b"pda"], bump)]
    pub pda: Account<'info, State>,
    #[account(mut, realloc = 8 + 64, realloc::payer = payer, realloc::zero = false)]
    pub grow: Account<'info, State>,
    pub payer: Signer<'info>,
}
pub fn handler(ctx: Context<Delegate>) -> Result<()> {
    system_program::assign(cpi_ctx, &OTHER)?;
    Ok(())
}
"#;

#[test]
fn anchor_old_flags_dm009_dm003() {
    let r = scan_with(ANCHOR_SRC, Some("0.30.1"), None);
    let i = ids(&r);
    assert!(i.contains(&"DM009"), "{i:?}");
    assert!(i.contains(&"DM003"), "{i:?}");
    assert!(r
        .findings
        .iter()
        .filter(|f| f.rule_id == "DM009")
        .all(|f| f.severity == Severity::High));
}

#[test]
fn anchor_new_is_clean() {
    let r = scan_with(ANCHOR_SRC, Some("1.2.2"), None);
    let i = ids(&r);
    assert!(!i.contains(&"DM009") && !i.contains(&"DM003"), "{i:?}");
}

#[test]
fn anchor_unknown_version_is_medium() {
    let r = scan(ANCHOR_SRC);
    assert!(r
        .findings
        .iter()
        .filter(|f| f.rule_id == "DM009")
        .all(|f| f.severity == Severity::Medium));
}

#[test]
fn pinocchio_old_realloc() {
    let src = "fn f(a: &AccountInfo) { a.realloc(10, true).unwrap(); }";
    assert!(ids(&scan_with(src, None, Some("0.8.4"))).contains(&"DM011"));
    assert!(!ids(&scan_with(src, None, Some("0.9.0"))).contains(&"DM011"));
}

#[test]
fn suppression_comment() {
    let src = "fn f(a: &AccountInfo) {\n    // dm-scan:allow(DM001)\n    a.realloc(100, false).unwrap();\n}";
    assert!(!ids(&scan(src)).contains(&"DM001"));
}

#[test]
fn regex_fallback_on_parse_error() {
    let src = "fn broken( { a.realloc(1, false); let p = d.as_ptr().sub(8);";
    let r = scan(src);
    assert_eq!(r.regex_fallback_files.len(), 1);
    let i = ids(&r);
    assert!(i.contains(&"DM001") && i.contains(&"DM004"), "{i:?}");
}

#[test]
fn min_severity_filter() {
    let opts = ScanOptions {
        min_severity: Severity::Medium,
        ..Default::default()
    };
    let r = scan_source_text(
        "t.rs",
        "fn f() { unsafe { } }",
        &DepVersions::default(),
        &opts,
    );
    assert!(r.findings.is_empty());
}
