// This file intentionally does not parse (unbalanced braces from a macro-generated snippet),
// so dm-scan falls back to line-based regex rules.
pub fn broken(account: &AccountInfo {
    account.realloc(64, false)?;
    let len = unsafe { *(account.data.borrow().as_ptr().sub(8) as *const u64) };
