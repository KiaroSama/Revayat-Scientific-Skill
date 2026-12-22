#[test]
fn split_isolates_respect_explicit_html_paragraph_breaks() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("document.html");
    for (gap, expected) in [
        ("<em>&#x2029;</em>", 0),
        ("\u{2029}", 0),
        ("\u{85}", 0),
        ("\u{1c}", 0),
        ("\u{1d}", 0),
        ("\u{1e}", 0),
        ("<em>/</em>", 1),
        ("\u{2028}", 1),
        ("<em>&#x2028;</em>", 1),
        ("\n", 1),
    ] {
        fs::write(
            &path,
            format!("<html lang=fa dir=rtl><span dir=ltr>OP_IF</span>{gap}<span dir=ltr>OP_NOTIF</span></html>"),
        )
        .unwrap();
        let findings =
            lint::check(&Source::load(&path).unwrap(), &[], None, "system-docs").unwrap();
        let count = findings
            .iter()
            .filter(|f| f.check == "split-isolate")
            .count();
        assert_eq!(count, expected, "{gap:?}");
    }
}

#[test]
fn split_isolates_respect_visible_inline_image_barriers() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("document.html");
    for (gap, expected) in [
        ("<img src='figure.png' dir=ltr>", 0),
        ("<image src='figure.png' dir=ltr>", 0),
        ("<img src='figure.png' dir=ltr hidden>", 1),
        ("<span hidden><image src='figure.png' dir=ltr></span>", 1),
        ("<em>/</em>", 1),
    ] {
        fs::write(
            &path,
            format!("<html lang=fa dir=rtl><span dir=ltr>OP_IF</span>{gap}<span dir=ltr>OP_NOTIF</span></html>"),
        )
        .unwrap();
        let findings =
            lint::check(&Source::load(&path).unwrap(), &[], None, "system-docs").unwrap();
        let count = findings
            .iter()
            .filter(|f| f.check == "split-isolate")
            .count();
        assert_eq!(count, expected, "{gap}");
    }
}

#[test]
fn term_brief_matches_supplementary_han_in_unspaced_text() {
    let rows = terms::approved_rows("source\toutput\n𠮷\tنام\n").unwrap();
    let hits = terms::candidate_brief("𠮷野家\n𠮷", rows).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].locations,
        [
            terms::TermLocation { line: 1, column: 1 },
            terms::TermLocation { line: 2, column: 1 },
        ]
    );
}

#[test]
fn term_brief_respects_combining_marks_as_part_of_words() {
    let rows = terms::approved_rows("source\toutput\ncafe\tکافه\n").unwrap();
    let hits = terms::candidate_brief("cafe\u{301}\ncafe\n\u{301}cafe", rows).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].locations,
        [terms::TermLocation { line: 2, column: 1 }]
    );
}

#[test]
fn persian_emphasis_does_not_trigger_english_suffix() {
    let d = tempfile::tempdir().unwrap();
    for (ext, body, count) in [
        ("tex", r"\emph{فارسی}ی", 0),
        ("tex", r"\en{Server}ی", 1),
        ("tex", "Serverی،", 1),
        ("tex", r"\texttt{Serverی}", 0),
        ("html", "<span>فارسی</span>ی", 0),
        ("html", "<span dir=\"ltr\">Server</span>ی", 1),
        ("html", "<bdi dir=\"ltr\">Server</bdi>ی،", 1),
        ("html", "Serverی؛", 1),
        ("html", "<code>Serverی</code>", 0),
    ] {
        let path = d.path().join(format!("source.{ext}"));
        fs::write(&path, if ext == "tex" { format!("\\begin{{document}}\n{body}\n\\end{{document}}") } else { format!("<html lang=\"fa\" dir=\"rtl\"><body>\n{body}\n</body></html>") }).unwrap();
        let findings = lint::check(&Source::load(&path).unwrap(), &[], None, "system-docs").unwrap();
        let suffixes: Vec<_> = findings.iter().filter(|f| f.check == "fa-morphology").collect();
        assert_eq!(suffixes.len(), count, "{body}: {findings:?}");
        assert!(suffixes.iter().all(|f| f.line == 2));
    }
}

#[test]
fn job_lint_advice_respects_approved_alias() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("source.tex");
    fs::write(&path, "\\begin{document}\nنام آزمایشی\nنام دیگر\n\\end{document}").unwrap();
    fs::write(d.path().join("terms.tsv"), "source\toutput\tstep\tcount\tforbidden_fa\tstatus\nOriginalAlias\tCanonicalAlias\t1\t1\tنام آزمایشی\tapproved\nPendingAlias\tOtherAlias\t1\t1\tنام دیگر\tpending\n").unwrap();
    let found = lint::lint_file(&path, &LintOptions { level: "journal".into(), ..LintOptions::default() }).unwrap();
    let terms: Vec<_> = found.iter().filter(|f| f.check == "forbidden-fa").collect();
    assert_eq!(terms.len(), 1, "{found:?}");
    assert_eq!(terms[0].line, 2);
    assert!(terms[0].message.contains("OriginalAlias"));
    assert!(terms[0].message.contains("approved English output from terms.tsv"));
    assert!(!terms[0].message.contains("keep \"OriginalAlias\""));
    let found = lint::check(&Source::load(&path).unwrap(), &[("HouseForm".into(), "نام دیگر".into(), "house".into())], None, "journal").unwrap();
    assert!(found.iter().any(|f| f.check == "forbidden-fa" && f.line == 3 && f.message.contains("keep \"HouseForm\"")));
}

#[test]
fn longest_term_lookup_bounds_overlap_checks() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("source.html");
    let pairs = [
        ("short".into(), "گره".into(), "fixture".into()),
        ("first".into(), "گره پردازش".into(), "fixture".into()),
        ("tie".into(), "گره پردازش".into(), "fixture".into()),
    ];
    for count in [128, 256] {
        let lines = ["<p>گره <b>پردازش</b>، گره</p>\n", "<p>گره</p>\n"].repeat(count);
        fs::write(&path, format!("<html lang=\"fa\" dir=\"rtl\"><body>\n{}</body></html>", lines.concat())).unwrap();
        let found = lint::check(&Source::load(&path).unwrap(), &pairs, None, "system-docs").unwrap();
        let actual: Vec<_> = found.iter().filter(|f| f.check == "forbidden-fa").map(|f| (f.line, f.message.clone())).collect();
        let mut expected = Vec::new();
        for (term, en) in [("گره پردازش", "first"), ("گره", "short")] {
            for line in 0..lines.len() {
                if en == "first" && line % 2 != 0 {
                    continue;
                }
                expected.push((line + 2, format!("{term:?} is a calque of {en:?} (fixture); keep {en:?} in an LTR isolate")));
            }
        }
        assert_eq!(actual, expected);
    }
}
