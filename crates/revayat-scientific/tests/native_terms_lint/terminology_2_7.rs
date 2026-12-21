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
