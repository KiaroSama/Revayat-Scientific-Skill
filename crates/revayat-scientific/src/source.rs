//! Located immutable source model shared by lint, inventory and verification.
use crate::tex::{
    MATH_ENVIRONMENTS, Region, RegionKind, SourceClosure, balanced_argument, definitions,
    document_extent, mask_regions, source_closure,
};
use anyhow::Result;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
#[path = "source_query.rs"]
pub(crate) mod query;

#[derive(Clone, Debug)]
pub struct Isolate {
    pub start: usize,
    pub end: usize,
    pub body: String,
}

#[derive(Debug)]
pub struct TexSource {
    pub path: PathBuf,
    pub closure: SourceClosure,
    pub live: String,
    pub structural: String,
    pub comments: Vec<(usize, usize)>,
    pub literals: Vec<(usize, usize)>,
    pub isolates: Vec<Isolate>,
    pub identity: Vec<(usize, usize)>,
    pub protected: Vec<(usize, usize)>,
    pub direction_scopes: BTreeMap<String, Vec<(usize, usize)>>,
    pub preamble_end: usize,
    pub body_end: usize,
    pub(crate) bidi_paragraphs: Vec<usize>,
    waivers: BTreeMap<(PathBuf, usize), BTreeSet<String>>,
    inert_spans: Vec<(usize, usize)>,
}

impl TexSource {
    pub fn load(path: &Path) -> Result<Self> {
        let path = std::fs::canonicalize(path)?;
        let closure = source_closure(&path, None)?;
        let mut regions = closure.lexical_regions()?;
        // Owned data uses the same accepted literal boundaries as dependency
        // discovery and extraction. Mask them before backslash normalization
        // so their payload cannot become image, listing, or direction syntax.
        regions.extend(
            closure
                .literal_spans()?
                .into_iter()
                .map(|(start, end)| Region {
                    start,
                    end,
                    kind: RegionKind::Literal,
                }),
        );
        regions.extend(
            closure
                .data_comments()?
                .into_iter()
                .map(|(start, end)| Region {
                    start,
                    end,
                    kind: RegionKind::Comment,
                }),
        );
        let live = mask_regions(&closure.text, &regions).replace("\\\\", "  ");
        let mut structural = live.as_bytes().to_vec();
        // Definition names retain control-symbol backslashes; the separate
        // prose projection preserves byte offsets and document boundaries.
        let definition_ranges = closure.definition_ranges()?;
        let prose = definitions::mask(&live, &definition_ranges);
        let (preamble_end, body_end) = document_extent(&prose);
        let mut source = Self {
            path,
            closure,
            live,
            structural: String::new(),
            comments: Vec::new(),
            literals: Vec::new(),
            isolates: Vec::new(),
            identity: Vec::new(),
            protected: definition_ranges.clone(),
            direction_scopes: ["latin", "LTR", "LR"]
                .map(|s| (s.to_owned(), Vec::new()))
                .into(),
            preamble_end,
            body_end,
            bidi_paragraphs: Vec::new(),
            waivers: BTreeMap::new(),
            inert_spans: Vec::new(),
        };
        for region in regions {
            match region.kind {
                RegionKind::Comment => source.comments.push((region.start, region.end)),
                RegionKind::Literal => {
                    source.protected.push((region.start, region.end));
                    source.literals.push((region.start, region.end));
                    if source.text()[region.start..].starts_with("\\begin{") {
                        let end =
                            region.start + source.text()[region.start..].find('}').unwrap() + 1;
                        structural[region.start..end]
                            .copy_from_slice(&source.text().as_bytes()[region.start..end]);
                    }
                }
            }
        }
        source.structural =
            String::from_utf8(structural).expect("ASCII literal opener replacement");
        let environments = Regex::new(r"\\(begin|end)\{([^{}]+)\}")?;
        let lr = Regex::new(r"\\LR\s*\{")?;
        direction_scopes(&prose, 0, &environments, &lr, &mut source.direction_scopes);
        for (start, end) in definition_ranges {
            direction_scopes(
                &source.live[start..end],
                start,
                &environments,
                &lr,
                &mut source.direction_scopes,
            );
        }
        source
            .protected
            .extend([(0, preamble_end), (body_end, source.text().len())]);
        for env in ["verbatim", "Verbatim", "lstlisting", "latin", "minted"]
            .into_iter()
            .chain(MATH_ENVIRONMENTS)
        {
            let pattern = format!(
                "(?s){}.*?{}",
                regex::escape(&format!("\\begin{{{env}}}")),
                regex::escape(&format!("\\end{{{env}}}"))
            );
            for item in Regex::new(&pattern)?.find_iter(&prose) {
                source.protected.push((item.start(), item.end()));
                if env == "latin" {
                    source.identity.push((item.start(), item.end()));
                }
            }
        }
        source.protected.extend(math_regions(&prose));
        let arg_only = [
            "begin",
            "end",
            "label",
            "ref",
            "eqref",
            "cite",
            "url",
            "href",
            "input",
            "include",
            "includegraphics",
            "bibitem",
            "bibliography",
            "usepackage",
            "documentclass",
            "settextfont",
            "setlatintextfont",
            "setmonofont",
            "setdigitfont",
            "hypersetup",
            "setlength",
            "hspace",
            "vspace",
            "rule",
            "newcommand",
            "renewcommand",
            "texttt",
            "citetitle",
            "definecolor",
            "geometry",
            "addcontentsline",
            "pdfstringdefDisableCommands",
            "IfFontExistsTF",
        ];
        let body = &prose[..body_end];
        let delimiters = query::DelimiterIndex::new(body, preamble_end);
        let mut bidi_exclusions = source.protected.clone();
        bidi_exclusions.extend_from_slice(&source.comments);
        let mut header_end = preamble_end;
        for cap in Regex::new(r"\\([A-Za-z@]+)\*?\s*(\[|\{)")?.captures_iter(body) {
            let full = cap.get(0).unwrap();
            if full.start() < preamble_end {
                continue;
            }
            let mut open = full.end() - 1;
            if &cap[2] == "[" {
                let Some(end) = delimiters.end(open) else {
                    continue;
                };
                source.protected.push((open, end));
                bidi_exclusions.push((open, end));
                open = body.len() - body[end..].trim_start().len();
            }
            if full.start() < header_end || body.as_bytes().get(open) != Some(&b'{') {
                continue;
            }
            // Optional contents can be matched again by the header regex.
            header_end = open + 1;
            let Some(end) = delimiters.end(open) else {
                continue;
            };
            let close = end - 1;
            if ["lr", "en", "textenglish", "lasttext"].contains(&&cap[1]) {
                source.protected.push((open + 1, close));
                bidi_exclusions.push((open + 1, close));
                source.isolates.push(Isolate {
                    start: full.start(),
                    end,
                    body: source.live[open + 1..close].to_owned(),
                });
            } else if arg_only.contains(&&cap[1]) {
                source.protected.push((full.start(), end));
                bidi_exclusions.push((full.start(), end));
            } else {
                source.protected.push((full.start(), open));
            }
        }
        // Classify paragraph commands before ordinary command names become
        // protected; arguments, comments, literals, and math remain excluded.
        let mut exclusions = bidi_exclusions;
        exclusions.sort_unstable();
        let mut maximum_end = 0;
        for (_, end) in &mut exclusions {
            maximum_end = maximum_end.max(*end);
            *end = maximum_end;
        }
        for item in Regex::new(r"\\[A-Za-z@]+\*?")?.find_iter(&prose) {
            if matches!(item.as_str().trim_end_matches('*'), "\\par" | "\\item") {
                let i = exclusions.partition_point(|&(start, _)| start <= item.start());
                if i == 0 || item.start() >= exclusions[i - 1].1 {
                    source.bidi_paragraphs.push(item.start());
                }
            }
            source.protected.push((item.start(), item.end()));
        }
        // Directives inside a protected identity/code/math region are data,
        // even when their comment token shares a line with later live prose.
        let non_comments = query::merge_spans(std::mem::take(&mut source.protected));
        let waiver_comments: Vec<_> = source
            .comments
            .iter()
            .copied()
            .filter(|comment| !query::contains_span(&non_comments, comment.0))
            .collect();
        source.protected = query::merge_spans(
            non_comments
                .into_iter()
                .chain(source.comments.iter().copied())
                .collect(),
        );
        source.inert_spans = query::merge_spans(
            source
                .comments
                .iter()
                .copied()
                .chain(source.literals.iter().map(|&(start, end)| {
                    // Keep the genuine listing opener visible to the direction check.
                    (
                        start + usize::from(source.text()[start..].starts_with("\\begin{")),
                        end,
                    )
                }))
                .collect(),
        );
        let waiver_pattern = Regex::new(r"fa-lint:\s*allow\s+([\w-]+)")?;
        for &(start, end) in &waiver_comments {
            let mut additions = Vec::new();
            for cap in waiver_pattern.captures_iter(&source.text()[start..end]) {
                let key = source
                    .closure
                    .waiver_location((start + cap.get(0).unwrap().start()) as isize);
                additions.push((key, cap[1].to_owned()));
            }
            for (key, check) in additions {
                source.waivers.entry(key).or_default().insert(check);
            }
        }
        Ok(source)
    }

    pub fn text(&self) -> &str {
        &self.closure.text
    }

    pub fn location(&self, pos: usize) -> (PathBuf, usize) {
        self.closure.location(pos as isize)
    }

    pub fn is_protected(&self, pos: usize) -> bool {
        query::contains_span(&self.protected, pos)
    }

    pub fn inert(&self, pos: usize) -> bool {
        if pos < self.preamble_end || pos >= self.body_end {
            return true;
        }
        query::contains_span(&self.inert_spans, pos)
    }

    pub fn suppressed(&self, pos: usize, check: &str) -> bool {
        let (path, line) = self.closure.waiver_location(pos as isize);
        query::allowed(&self.waivers, &path, line, check)
    }

    pub fn in_direction_scope(&self, pos: usize, names: &[&str]) -> bool {
        names.iter().any(|name| {
            self.direction_scopes.get(*name).is_some_and(|scopes| {
                scopes
                    .iter()
                    .any(|(start, end)| *start <= pos && pos < *end)
            })
        })
    }

    pub fn image_references(&self) -> Vec<(usize, String)> {
        Regex::new(r"\\includegraphics\*?\s*(?:\[[^\]]*\]\s*)?\{([^{}]+)\}")
            .unwrap()
            .captures_iter(&self.live)
            .filter(|cap| !self.inert(cap.get(0).unwrap().start()))
            .map(|cap| (cap.get(0).unwrap().start(), cap[1].trim().to_owned()))
            .collect()
    }
}

fn direction_scopes(
    text: &str,
    offset: usize,
    environments: &Regex,
    lr: &Regex,
    scopes: &mut BTreeMap<String, Vec<(usize, usize)>>,
) {
    let mut stack = Vec::new();
    for cap in environments.captures_iter(text) {
        let full = cap.get(0).unwrap();
        if &cap[1] == "begin" {
            stack.push((cap[2].to_owned(), full.end()));
        } else if stack.last().is_some_and(|(name, _)| name == &cap[2]) {
            let (name, start) = stack.pop().unwrap();
            if let Some(ranges) = scopes.get_mut(&name) {
                ranges.push((offset + start, offset + full.start()));
            }
        }
    }
    for item in lr.find_iter(text) {
        let open = item.end() - 1;
        if let Ok(end) = balanced_argument(text, open) {
            scopes
                .get_mut("LR")
                .unwrap()
                .push((offset + open + 1, offset + end - 1));
        }
    }
}

fn math_regions(text: &str) -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let tail = &text[pos..];
        let matched = [("$$", "$$"), ("$", "$"), ("\\[", "\\]"), ("\\(", "\\)")]
            .into_iter()
            .find(|(open, _)| {
                tail.starts_with(open)
                    && !(open.starts_with('$') && pos > 0 && text.as_bytes()[pos - 1] == b'\\')
            });
        if let Some((open, close)) = matched {
            let begin = pos + open.len();
            let mut end = begin;
            while end < text.len() {
                if text[end..].starts_with(close)
                    && !(close.starts_with('$') && end > 0 && text.as_bytes()[end - 1] == b'\\')
                {
                    break;
                }
                end += text[end..].chars().next().unwrap().len_utf8();
            }
            if end < text.len() {
                regions.push((pos, end + close.len()));
                pos = end + close.len();
                continue;
            }
        }
        pos += tail.chars().next().unwrap().len_utf8();
    }
    regions
}
