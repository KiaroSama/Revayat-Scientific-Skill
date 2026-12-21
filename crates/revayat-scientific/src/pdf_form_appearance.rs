use super::*;
use lopdf::{Dictionary, content::Operation};

// Named property lists can retain stale ActualText through the copied
// resource dictionary. Only inline properties can be checked here.
fn check_properties(ops: &[Operation]) -> Result<()> {
    for op in ops.iter().filter(|op| op.operator == "BDC") {
        ensure!(
            matches!(
                op.operands.as_slice(),
                [Object::Name(_), Object::Dictionary(_)]
            ),
            "cannot verify the field's accessible text: use an appearance with inline PDF properties"
        );
    }
    Ok(())
}

fn actual(op: &Operation) -> Option<&Object> {
    if op.operator != "BDC" {
        return None;
    }
    op.operands.get(1)?.as_dict().ok()?.get(b"ActualText").ok()
}

pub(super) fn retained(stream: &Stream) -> Result<Vec<Operation>> {
    let bytes = crate::pdf_content::decoded(stream)?;
    let ops = Content::decode(&bytes)?.operations;
    check_properties(&ops)?;
    // A second label or text object can belong to the form itself.
    // Only the single marked value written by our shaper is replaceable.
    let mut values = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| actual(op).is_some());
    let value = values.next();
    ensure!(
        values.next().is_none() && ops.iter().filter(|op| op.operator == "BT").count() <= 1,
        "ambiguous text runs in field appearance"
    );
    if let Some((index, marker)) = value {
        ensure!(
            marker.operands.first().and_then(|o| o.as_name().ok()) == Some(b"Span".as_slice())
                && ops.get(index + 1).is_some_and(|op| op.operator == "BT")
                && ops.get(index + 2).is_some_and(|op| op.operator == "Tf"
                    && op.operands.first().and_then(|o| o.as_name().ok())
                        == Some(b"RvForm".as_slice())),
            "unknown logical text in field appearance"
        );
    }
    let mut output: Vec<Operation> = Vec::new();
    let mut marks = Vec::new();
    let mut replacing = false;
    let mut in_text = false;
    let mut depth = 0usize;
    let mut ops = ops.into_iter().peekable();
    while let Some(op) = ops.next() {
        match op.operator.as_str() {
            "BDC" | "BMC" => {
                ensure!(marks.len() < 128 && !in_text, "invalid marked appearance");
                let value = actual(&op).is_some();
                ensure!(!replacing, "ambiguous nested value appearance");
                marks.push(value);
                if value {
                    replacing = true;
                    continue;
                }
            }
            "EMC" => {
                ensure!(!in_text, "unclosed appearance text");
                if marks.pop().context("unbalanced marked appearance")? {
                    replacing = false;
                    // Drop the empty clip around our previous value, leaving
                    // unrelated border and background drawing untouched.
                    if let [.., save, rect, clip, end] = output.as_slice()
                        && save.operator == "q"
                        && rect.operator == "re"
                        && clip.operator == "W"
                        && end.operator == "n"
                        && ops.next_if(|next| next.operator == "Q").is_some()
                    {
                        depth = depth.checked_sub(1).context("unbalanced appearance clip")?;
                        output.truncate(output.len() - 4);
                    }
                    continue;
                }
            }
            "BT" => {
                ensure!(!in_text, "nested text in field appearance");
                in_text = true;
                continue;
            }
            "ET" => {
                ensure!(in_text, "unbalanced field appearance");
                in_text = false;
                continue;
            }
            _ if in_text => continue,
            _ if replacing => bail!("ambiguous graphics inside field value"),
            "q" => depth += 1,
            "Q" => {
                depth = depth
                    .checked_sub(1)
                    .context("unbalanced appearance graphics")?
            }
            _ => {}
        }
        output.push(op);
    }
    ensure!(
        !in_text && marks.is_empty() && depth == 0,
        "unbalanced field appearance"
    );
    Ok(output)
}

pub(super) fn verify(doc: &Document, widget: &Dictionary, expected: &str) -> Result<()> {
    let ap = resolved(doc, widget.get(b"AP")?)?.as_dict()?;
    let normal = resolved(doc, ap.get(b"N")?)?.as_stream()?;
    let content = Content::decode(&crate::pdf_content::decoded(normal)?)?;
    check_properties(&content.operations)?;
    let mut values = content.operations.iter().filter_map(actual);
    let value = values.next().context("missing logical appearance text")?;
    ensure!(
        text(value)? == expected && values.next().is_none(),
        "field appearance text disagrees with value"
    );
    Ok(())
}
