use super::*;
#[test]
fn printed_transform_is_not_mirroring_css() {
    for body in [
        r#"<code>transform:scaleX(-1)</code>"#,
        r#"<p data-x="transform:scaleX(-1)">x</p>"#,
        r#"<style>p{ /* transform:scaleX(-1) */ content:'transform:scaleX(-1)'}</style>"#,
        r#"<textarea>transform:scaleX(-1)</textarea>"#,
    ] {
        assert!(
            !findings(body).iter().any(|f| f.check == "mirrored-image"),
            "{body}"
        );
    }
    for body in [
        r#"<p style="transform: scaleX(-1)">x</p>"#,
        "<style>img {transform: scaleX(-1)}</style>",
    ] {
        assert_eq!(
            findings(body)
                .iter()
                .filter(|f| f.check == "mirrored-image")
                .count(),
            1
        );
    }
}
