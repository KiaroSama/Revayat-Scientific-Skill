//! Printed table-of-contents contract for the shipped static HTML template.
use super::{ParsedHtml, member};

pub(crate) const PAGED_TOC_ENGINE_ERROR: &str =
    "generated table-of-contents page numbers require WeasyPrint; use --engine weasyprint \
     or replace toc-leaf links with explicitly reviewed folios";

impl ParsedHtml {
    /// The shipped template reserves nav.toc a.toc-leaf for generated page
    /// counters. Chromium drops that generated content. Ordinary links and
    /// manual folios must not require an alternate renderer.
    pub(crate) fn requires_paged_toc(&self) -> bool {
        let mut toc_end = 0;
        for node in &self.nodes {
            if node.start >= toc_end {
                toc_end = 0;
            }
            if node.namespace != "html" || node.text_excluded {
                continue;
            }
            if node.tag == "nav" && member(node.attr("class"), "toc") {
                toc_end = toc_end.max(node.content_end);
            } else if node.start < toc_end
                && node.tag == "a"
                && member(node.attr("class"), "toc-leaf")
            {
                return true;
            }
        }
        false
    }
}
