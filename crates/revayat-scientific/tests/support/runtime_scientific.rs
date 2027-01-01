use super::fixture::{Fixture, repo};
use anyhow::Result;
use std::fs;
#[cfg(target_os = "linux")]
pub(super) fn probe_output_integrity() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::create_dir(root.join("input"))?;
    fs::create_dir(root.join("output"))?;
    fs::write(root.join("input/sentinel.txt"), b"public sandbox fixture")?;
    fs::write(root.join("output/probe.txt"), b"allowed output\n")?;
    fs::write(
        root.join("output/public-one.txt"),
        b"public harmless first\n",
    )?;
    fs::write(
        root.join("output/public-two.txt"),
        b"public harmless second\n",
    )?;
    {
        use lopdf::{Document, Object, Stream, dictionary};
        let mut pdf = Document::with_version("1.7");
        let pages = pdf.new_object_id();
        let content = pdf.add_object(Stream::new(dictionary! {}, Vec::new()));
        let page = pdf.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages,
            "MediaBox" => vec![0.into(), 0.into(), 200.into(), 300.into()],
            "Contents" => content, "Resources" => dictionary! {},
        });
        pdf.objects.insert(
            pages,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![Object::Reference(page)], "Count" => 1,
            }),
        );
        let catalog = pdf.add_object(dictionary! {"Type" => "Catalog", "Pages" => pages});
        pdf.trailer.set("Root", catalog);
        pdf.save(root.join("output/document.pdf"))?;
    }
    let proof = serde_json::json!({
        "verified":true,"checks":29,"output_mount":"tmpfs",
        "output_bytes":268435456,"per_file_bytes":268435456,
        "per_file_efbig":true,"aggregate_enospc":true,
        "tex_openout_files":2,"ordinary_pdf":true,
    });
    fs::write(
        root.join("output/sandbox-verified.json"),
        serde_json::to_vec(&proof)?,
    )?;
    revayat_scientific::sandbox::verify_probe_output(root)?;
    for (name, bytes) in [
        ("input/sentinel.txt", b"changed input".as_slice()),
        ("output/probe.txt", b"allowed output".as_slice()),
        ("output/public-one.txt", b"changed first output".as_slice()),
        ("output/public-two.txt", b"changed second output".as_slice()),
    ] {
        let path = root.join(name);
        let original = fs::read(&path)?;
        fs::write(&path, bytes)?;
        assert!(revayat_scientific::sandbox::verify_probe_output(root).is_err());
        fs::write(path, original)?;
    }
    for (field, invalid) in [
        ("checks", serde_json::json!(28)),
        ("output_mount", serde_json::json!("bind")),
        ("output_bytes", serde_json::json!(536870912)),
        ("per_file_bytes", serde_json::json!(536870912)),
        ("per_file_efbig", serde_json::json!(false)),
        ("aggregate_enospc", serde_json::json!(false)),
        ("tex_openout_files", serde_json::json!(1)),
        ("ordinary_pdf", serde_json::json!(false)),
    ] {
        let mut changed = proof.clone();
        changed[field] = invalid;
        fs::write(
            root.join("output/sandbox-verified.json"),
            serde_json::to_vec(&changed)?,
        )?;
        assert!(
            revayat_scientific::sandbox::verify_probe_output(root).is_err(),
            "{field}"
        );
    }
    Ok(())
}
pub(super) fn multipart_geometry_images_math_and_verified_delivery() -> Result<()> {
    let f = Fixture::new()?;
    fs::create_dir(f.root.join("chapters"))?;
    fs::create_dir(f.root.join("figures"))?;
    image::RgbImage::from_pixel(600, 300, image::Rgb([120, 180, 220]))
        .save(f.root.join("figures/plot.png"))?;
    let template =
        fs::read_to_string(repo().join("skills/revayat-scientific/assets/rtl-document.tex"))?
            .replace(
                "paperwidth=210mm,paperheight=297mm",
                "paperwidth=180mm,paperheight=240mm",
            )
            .replace("\\maketitle", "\\maketitle\n\\input{chapters/body}");
    let source = f.root.join("document.tex");
    fs::write(&source, template)?;
    let figure = "\n\\begin{LTR}\\includegraphics[width=50mm]{figures/plot.png}\\end{LTR}\n\\begin{tabular}{ll}کمیت & مقدار \\\\ دما & \\en{23.5 C} \\\\ \\end{tabular}\n\\begin{latin}La mesure dépend des conditions expérimentales.\\end{latin}\n";
    let body = fs::read_to_string(repo().join("tests/fixtures/build-smoke-body.tex"))?.replacen(
        "\\clearpage",
        &format!("{figure}\\clearpage"),
        1,
    );
    fs::write(f.root.join("chapters/body.tex"), body)?;
    fs::write(f.root.join("manifest.txt"), b"plot.png\n")?;
    let args = vec![
        source.display().to_string(),
        "article".into(),
        "--engine".into(),
        "tex".into(),
        "--level".into(),
        "journal".into(),
        "--verify".into(),
        "--output-dir".into(),
        f.root.join("delivered").display().to_string(),
    ];
    let mut command = vec![
        "--timeout".into(),
        "240".into(),
        std::ffi::OsString::from("build"),
    ];
    command.extend(args.iter().map(std::ffi::OsString::from));
    let built = f.run(command.clone(), 260, [])?;
    if !built.success() {
        let error = anyhow::anyhow!("scientific build failed: {}", built.stderr_text());
        let evidence = repo().join(".scratch/native-render-evidence");
        fs::create_dir_all(&evidence)?;
        if source.with_extension("pdf").is_file() {
            fs::copy(source.with_extension("pdf"), evidence.join("multipart.pdf"))?;
        }
        fs::write(
            evidence.join("multipart-source.txt"),
            revayat_scientific::text_order::source_plain(&source)?,
        )?;
        return Err(error);
    }
    let document = revayat_scientific::pdf::open_pdf(&f.output, false)?;
    let pages = revayat_scientific::pdf::geometry(&document)?;
    assert!(pages.len() >= 3);
    for page in &pages {
        assert!((page.rect[2] - 180.0 * 72.0 / 25.4).abs() < 0.5);
        assert!((page.rect[3] - 240.0 * 72.0 / 25.4).abs() < 0.5);
    }
    // Poppler supplies independent floating word bounds, matching the baseline's
    // full body clip while excluding legitimate Persian footer/page-number text.
    let mut extraction = revayat_scientific::runtime::CommandSpec::new(
        revayat_scientific::runtime::executable("pdftotext")?,
    )
    .args(["-f", "1", "-l", "1", "-enc", "UTF-8", "-bbox"]);
    extraction
        .args
        .extend([f.output.clone().into_os_string(), "-".into()]);
    extraction.cwd = Some(f.root.clone());
    extraction.timeout = std::time::Duration::from_secs(30);
    extraction.max_output = 2 * 1024 * 1024;
    let extracted = revayat_scientific::runtime::run(&extraction)?;
    anyhow::ensure!(
        extracted.success(),
        "body text consumer failed: {}",
        extracted.stderr_text()
    );
    let text = std::str::from_utf8(&extracted.stdout)?;
    // Poppler emits an external XHTML DOCTYPE. Parse the document element only;
    // this independent consumer never resolves external entities or DTDs.
    let start = text
        .find("<html")
        .ok_or_else(|| anyhow::anyhow!("missing text XHTML root"))?;
    let xml = roxmltree::Document::parse(&text[start..])?;
    let words = xml
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "word");
    let mut first = String::new();
    for word in words {
        let coordinate = |name| -> Result<f64> {
            Ok(word
                .attribute(name)
                .ok_or_else(|| anyhow::anyhow!("missing word {name}"))?
                .parse()?)
        };
        let [x0, y0, x1, y1] = [
            coordinate("xMin")?,
            coordinate("yMin")?,
            coordinate("xMax")?,
            coordinate("yMax")?,
        ];
        if x0 >= 0. && y0 >= 0. && x1 <= pages[0].rect[2] && y1 <= pages[0].rect[3] - 55. {
            first.push_str(word.text().unwrap_or(""));
            first.push(' ');
        }
    }
    let compact = first.split_whitespace().collect::<String>();
    for number in ["3.14", "2.5", "0.25"] {
        assert!(
            compact.contains(number),
            "missing mathematical value {number}"
        );
    }
    assert!(
        !first
            .chars()
            .any(|c| ('\u{0660}'..='\u{0669}').contains(&c)
                || ('\u{06f0}'..='\u{06f9}').contains(&c)),
        "scientific numeric content must use ASCII digits"
    );
    assert!((1..=pages.len()).any(|p| {
        revayat_scientific::pdf_content::artwork(&document, p)
            .is_ok_and(|(_, images)| images.iter().any(|i| i.width == 600 && i.height == 300))
    }));
    assert_eq!(
        fs::read(&f.output)?,
        fs::read(source.with_extension("pdf"))?
    );
    for sample in f.samples() {
        image::open(sample)?;
    }
    let approved = fs::read(&f.output)?;
    let mut body = fs::read_to_string(f.root.join("chapters/body.tex"))?;
    body.push_str("\nاين متن باید رد شود.\n");
    fs::write(f.root.join("chapters/body.tex"), body)?;
    let failed = f.run(command, 90, [])?;
    assert!(!failed.success());
    assert!(failed.stderr_text().contains("arabic-letters"));
    assert_eq!(fs::read(&f.output)?, approved);
    f.clean()
}

/// Retain actual printed scientific identifiers, not merely off-page text streams.
pub(super) fn print_paragraph_identifiers_fit() -> Result<()> {
    use revayat_scientific::{pdf, runtime, tex_container as tex, weasyprint_container};
    use std::time::Duration;

    let f = Fixture::new()?;
    f.fonts()?;
    let config = tex::runtime_config()?;
    let template = fs::read_to_string(
        repo().join("skills/revayat-scientific/assets/rtl-document.html"),
    )?;
    let (head, _) = template
        .split_once("<body>")
        .ok_or_else(|| anyhow::anyhow!("RTL template body missing"))?;
    let head = head.replacen("size: 210mm 297mm", "size: 148mm 210mm", 1);
    let term = format!("BEGINTERM{}ENDTERM", "ScientificIdentifier".repeat(11));
    let code = format!("BEGINCODE{}ENDCODE", "ScientificIdentifier".repeat(11));
    let body = format!(
        r#"<body><p>متن <span dir="ltr" class="ltr">{term}</span> پایان</p><p>متن <code dir="ltr">{code}</code> پایان</p><p>کنترل <span dir="ltr">Control42</span> پایان</p></body></html>"#
    );
    let candidate = format!("{head}{body}");
    const WRAP: &str = "    @media print {\n      p { overflow-wrap: break-word; }\n    }\n";
    assert_eq!(candidate.matches(WRAP).count(), 1);
    let baseline = candidate.replacen(WRAP, "", 1);

    for (fixed, source) in [(false, baseline), (true, candidate)] {
        fs::write(&f.source, &source)?;
        weasyprint_container::render_html(&f.source, &f.output, config.clone(), None)?;
        assert_eq!(fs::read_to_string(&f.source)?, source);
        let document = pdf::open_pdf(&f.output, false)?;
        let pages = pdf::geometry(&document)?;
        assert_eq!(pages.len(), 1);
        let [_, _, width, height] = pages[0].rect;
        assert!((width - 148.0 * 72.0 / 25.4).abs() < 0.5);
        assert!((height - 210.0 * 72.0 / 25.4).abs() < 0.5);

        let mut extraction = runtime::CommandSpec::new(runtime::executable("pdftotext")?)
            .args(["-enc", "UTF-8", "-bbox"]);
        extraction
            .args
            .extend([f.output.clone().into_os_string(), "-".into()]);
        extraction.cwd = Some(f.root.clone());
        extraction.timeout = Duration::from_secs(30);
        extraction.max_output = 2 * 1024 * 1024;
        let extracted = runtime::run(&extraction)?;
        anyhow::ensure!(
            extracted.success(),
            "Poppler failed: {}",
            extracted.stderr_text()
        );
        let text = std::str::from_utf8(&extracted.stdout)?;
        let start = text
            .find("<html")
            .ok_or_else(|| anyhow::anyhow!("missing Poppler XHTML root"))?;
        let xml = roxmltree::Document::parse(&text[start..])?;
        let words = xml
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "word");
        let mut visible = String::new();
        for word in words {
            let coordinate = |name| -> Result<f64> {
                Ok(word
                    .attribute(name)
                    .ok_or_else(|| anyhow::anyhow!("missing word {name}"))?
                    .parse()?)
            };
            let [x0, y0, x1, y1] = [
                coordinate("xMin")?,
                coordinate("yMin")?,
                coordinate("xMax")?,
                coordinate("yMax")?,
            ];
            if fixed {
                assert!(
                    x0 >= 0. && y0 >= 0. && x1 <= width && y1 <= height,
                    "printed word outside the page: {x0}, {y0}, {x1}, {y1}"
                );
            }
            visible.extend(
                word.text()
                    .unwrap_or("")
                    .chars()
                    .filter(char::is_ascii_alphanumeric),
            );
        }
        assert_eq!(visible.matches("Control42").count(), 1);
        // The negative control removes only the new rule. A raw PDF text stream
        // can still contain glyphs outside the physical page; Poppler checks print visibility.
        let expected = if fixed { 1 } else { 0 };
        assert_eq!(visible.matches(term.as_str()).count(), expected);
        assert_eq!(visible.matches(code.as_str()).count(), expected);
        f.clean()?;
    }
    Ok(())
}
