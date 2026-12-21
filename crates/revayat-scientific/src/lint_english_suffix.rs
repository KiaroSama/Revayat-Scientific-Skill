use super::{Source, boundaries};
use anyhow::Result;
use regex::Regex;
use std::collections::BTreeSet;

pub(super) fn positions(src: &Source, structural: &str) -> Result<Vec<usize>> {
    let isolate_ends: BTreeSet<_> = src
        .isolates()
        .iter()
        .filter(|i| {
            i.body.bytes().any(|b| b.is_ascii_alphabetic())
                && !src
                    .identity()
                    .iter()
                    .any(|&(a, b)| a <= i.start && i.start < b)
        })
        .map(|i| i.end)
        .collect();
    Ok(Regex::new(r"(?:\}|(?i:</span>|</bdi>)|[A-Za-z])ی")?
        .find_iter(structural)
        .filter(|m| {
            let suffix = m.end() - 'ی'.len_utf8();
            !src.inert(m.start())
                && boundaries(structural, m.start(), m.end(), false, true)
                && !src.is_protected(suffix)
                && (isolate_ends.contains(&suffix)
                    || (m.as_str().starts_with(|c: char| c.is_ascii_alphabetic())
                        && !src.is_protected(m.start())))
        })
        .map(|m| m.start())
        .collect())
}
