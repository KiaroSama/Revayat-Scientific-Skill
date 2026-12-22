//! Static paragraph and literal whitespace information for isolate checks.
use super::ParsedHtml;

pub(super) fn preserved_newlines(tag: &str, style: &str, inherited: bool) -> bool {
    let mut preserve = matches!(tag, "pre" | "textarea" | "xmp" | "listing") || inherited;
    let mut important = false;
    // This tracks literal inline declarations, not a computed stylesheet cascade.
    for declaration in style.split(';') {
        let Some((name, value)) = declaration.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if !matches!(name.as_str(), "white-space" | "white-space-collapse") {
            continue;
        }
        let value = value.trim().to_ascii_lowercase();
        let priority = value.ends_with("!important");
        if important && !priority {
            continue;
        }
        let value = value.trim_end_matches("!important").trim();
        let selected = match value {
            "pre" | "pre-wrap" | "pre-line" if name == "white-space" => true,
            "normal" | "nowrap" if name == "white-space" => false,
            "break-spaces" | "preserve" | "preserve-breaks" => true,
            "collapse" | "preserve-spaces" | "discard" | "initial" => false,
            "inherit" | "unset" => inherited,
            _ => continue,
        };
        preserve = selected;
        important = priority;
    }
    preserve
}

impl ParsedHtml {
    pub(crate) fn isolate_gap(&self, start: usize, end: usize) -> Option<String> {
        let first_node = self.nodes.partition_point(|node| node.start < start);
        if self.nodes[first_node..]
            .iter()
            .take_while(|node| node.start < end)
            .any(|node| node.tag == "img" && !node.text_excluded)
        {
            return None;
        }
        let start = self.original_offset(start);
        let end = self.original_offset(end);
        let first = self.bidi_tokens.partition_point(|&(_, b, _, _)| b < start);
        let mut gap = String::new();
        for &(a, b, checked, preserve) in &self.bidi_tokens[first..] {
            if a > end {
                break;
            }
            if a == b {
                return None;
            }
            let a = a.max(start);
            let b = b.min(end);
            if a < b {
                let text = &self.text[self.normalized_offset(a)..self.normalized_offset(b)];
                if !checked || (preserve && text.contains(['\r', '\n'])) {
                    return None;
                }
                gap.push_str(text);
            }
        }
        Some(gap)
    }

    pub(crate) fn bidi_prose_ranges(
        &self,
    ) -> impl Iterator<Item = (usize, usize, bool, bool)> + '_ {
        self.bidi_tokens.iter().map(|&(a, b, checked, preserve)| {
            (
                self.normalized_offset(a),
                self.normalized_offset(b),
                checked,
                preserve,
            )
        })
    }
}
