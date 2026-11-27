//! Read dependency versions from Cargo.toml / Cargo.lock.

use semver::Version;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Dep {
    pub version: Version,
    /// File the version came from.
    pub source: String,
    pub line: Option<usize>,
    /// True if resolved from Cargo.lock (exact), false if it is the lower bound of a Cargo.toml requirement.
    pub exact: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DepVersions {
    pub anchor_lang: Option<Dep>,
    pub pinocchio: Option<Dep>,
    pub solana_program: Option<Dep>,
}

impl DepVersions {
    /// Build from explicit version strings (MCP / tests).
    pub fn from_strs(anchor: Option<&str>, pinocchio: Option<&str>) -> Self {
        let mk = |s: &str| {
            lower_bound(s).map(|version| Dep {
                version,
                source: "<provided>".into(),
                line: None,
                exact: true,
            })
        };
        DepVersions {
            anchor_lang: anchor.and_then(mk),
            pinocchio: pinocchio.and_then(mk),
            solana_program: None,
        }
    }
}

/// Lower bound of a Cargo version requirement ("0.30", "^0.29.0", "=1.2.2", ">=0.31, <0.33").
pub fn lower_bound(req: &str) -> Option<Version> {
    if let Ok(v) = Version::parse(req.trim()) {
        return Some(v);
    }
    let r = semver::VersionReq::parse(req.trim()).ok()?;
    let c = r
        .comparators
        .iter()
        .find(|c| !matches!(c.op, semver::Op::Less | semver::Op::LessEq))?;
    Some(Version::new(
        c.major,
        c.minor.unwrap_or(0),
        c.patch.unwrap_or(0),
    ))
}

const TRACKED: &[&str] = &["anchor-lang", "pinocchio", "solana-program"];

fn slot<'a>(d: &'a mut DepVersions, name: &str) -> &'a mut Option<Dep> {
    match name {
        "anchor-lang" => &mut d.anchor_lang,
        "pinocchio" => &mut d.pinocchio,
        _ => &mut d.solana_program,
    }
}

fn line_of(text: &str, needle: &str) -> Option<usize> {
    text.lines()
        .position(|l| l.trim_start().starts_with(needle))
        .map(|i| i + 1)
}

/// Prefer exact Cargo.lock versions; among several, keep the lowest (conservative).
fn offer(cur: &mut Option<Dep>, new: Dep) {
    let replace = match cur {
        None => true,
        Some(c) if new.exact && !c.exact => true,
        Some(c) if new.exact == c.exact => new.version < c.version,
        _ => false,
    };
    if replace {
        *cur = Some(new);
    }
}

pub fn read_versions(manifests: &[PathBuf]) -> DepVersions {
    let mut out = DepVersions::default();
    for m in manifests {
        let Ok(text) = std::fs::read_to_string(m) else {
            continue;
        };
        let Ok(doc) = text.parse::<toml::Table>() else {
            continue;
        };
        let src = m.to_string_lossy().into_owned();
        if m.file_name().and_then(|n| n.to_str()) == Some("Cargo.lock") {
            if let Some(pkgs) = doc.get("package").and_then(|p| p.as_array()) {
                for p in pkgs {
                    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if !TRACKED.contains(&name) {
                        continue;
                    }
                    if let Some(v) = p
                        .get("version")
                        .and_then(|v| v.as_str())
                        .and_then(|v| Version::parse(v).ok())
                    {
                        let line = text
                            .find(&format!("name = \"{name}\""))
                            .map(|i| text[..i].lines().count() + 1);
                        offer(
                            slot(&mut out, name),
                            Dep {
                                version: v,
                                source: src.clone(),
                                line,
                                exact: true,
                            },
                        );
                    }
                }
            }
            continue;
        }
        let mut tables = Vec::new();
        for key in ["dependencies", "dev-dependencies"] {
            if let Some(t) = doc.get(key).and_then(|t| t.as_table()) {
                tables.push(t.clone());
            }
        }
        if let Some(t) = doc
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(|t| t.as_table())
        {
            tables.push(t.clone());
        }
        for t in tables {
            for name in TRACKED {
                let req = match t.get(*name) {
                    Some(toml::Value::String(s)) => Some(s.clone()),
                    Some(toml::Value::Table(tt)) => tt
                        .get("version")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    _ => None,
                };
                if let Some(v) = req.as_deref().and_then(lower_bound) {
                    offer(
                        slot(&mut out, name),
                        Dep {
                            version: v,
                            source: src.clone(),
                            line: line_of(&text, name),
                            exact: false,
                        },
                    );
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lower_bounds() {
        assert_eq!(lower_bound("0.30").unwrap(), Version::new(0, 30, 0));
        assert_eq!(lower_bound("^0.29.1").unwrap(), Version::new(0, 29, 1));
        assert_eq!(lower_bound("=1.2.2").unwrap(), Version::new(1, 2, 2));
        assert_eq!(
            lower_bound(">=0.31, <0.33").unwrap(),
            Version::new(0, 31, 0)
        );
    }
}
