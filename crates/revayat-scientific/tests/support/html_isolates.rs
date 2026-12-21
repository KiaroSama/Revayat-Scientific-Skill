use super::*;
#[test]
fn isolate_text_preserves_inline_words_and_visibility() {
    let text = r#"<span dir="ltr">serv<em>ice</em>&#115;<span hidden>hidden</span><code>codes</code></span>"#;
    let m = model(text);
    assert_eq!(m.html.isolates[0].body, "services");
    assert_eq!(
        findings(text)
            .iter()
            .filter(|f| f.check == "en-plural")
            .count(),
        1
    );
    for n in [64, 128] {
        let repeated = model(&text.repeat(n));
        assert_eq!(repeated.html.isolates.len(), n);
        assert!(repeated.html.isolates.iter().all(|i| i.body == "services"));
    }
}
