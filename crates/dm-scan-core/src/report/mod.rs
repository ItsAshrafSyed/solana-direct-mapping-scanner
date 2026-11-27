//! Output formats: human text, JSON, SARIF 2.1.0.

pub mod sarif;
pub mod text;

use crate::finding::Report;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Sarif,
}

pub fn to_json<T: Serialize>(v: &T) -> String {
    serde_json::to_string_pretty(v).expect("serializable")
}

pub fn render(report: &Report, format: Format, color: bool) -> String {
    match format {
        Format::Text => text::render(report, color),
        Format::Json => to_json(report),
        Format::Sarif => to_json(&sarif::build(report)),
    }
}
