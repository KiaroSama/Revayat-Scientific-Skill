use crate::{source::TexSource, tex::definitions};
use anyhow::Result;
use regex::Regex;

pub(super) fn unguarded_headings(source: &TexSource) -> Result<Vec<usize>> {
    let structural = definitions::mask(&source.structural, &source.closure.definition_ranges()?);
    if Regex::new(r"\\pdfstringdefDisableCommands\b")?.is_match(&structural[..source.body_end]) {
        return Ok(Vec::new());
    }
    let headings = Regex::new(
        r"\\(?:section|subsection|subsubsection|chapter|caption)\*?\{[^}]*\\(?:lr|en)\b",
    )?;
    Ok(headings
        .find_iter(&structural[source.preamble_end..source.body_end])
        .map(|item| item.start() + source.preamble_end)
        .filter(|&pos| !source.inert(pos))
        .collect())
}
