use crate::html::ParsedHtml;
use regex::Regex;

pub(super) fn positions(html: &ParsedHtml) -> anyhow::Result<Vec<usize>> {
    let mut positions = Vec::new();
    let ignored =
        Regex::new(r#"(?s)/\*.*?(?:\*/|\z)|"(?:\\.|[^"\\])*(?:"|\z)|'(?:\\.|[^'\\])*(?:'|\z)"#)?;
    let decl = Regex::new(r"(?i)(?:^|[;{])\s*(?:-webkit-)?transform\s*:\s*([^;{}]*)")?;
    let flip = Regex::new(r"(?i)\bscalex\(\s*-1(?:\.0*)?\s*\)")?;
    let mut inspect = |css: &str, start: usize, inline: bool| {
        let mut bytes = css.as_bytes().to_vec();
        for skipped in ignored.find_iter(css) {
            bytes[skipped.range()].fill(b' ');
        }
        let cleaned = std::str::from_utf8(&bytes).expect("masked entire CSS tokens");
        for capture in decl.captures_iter(cleaned) {
            let value = capture.get(1).unwrap();
            for hit in flip.find_iter(value.as_str()) {
                positions.push(if inline {
                    start
                } else {
                    start + value.start() + hit.start()
                });
            }
        }
    };
    for node in &html.nodes {
        if node.tag == "style" {
            inspect(
                &html.text[node.content..node.content_end],
                node.content,
                false,
            );
        }
        if let Some(css) = node.attrs.get("style") {
            inspect(css, node.start, true);
        }
    }
    Ok(positions)
}
