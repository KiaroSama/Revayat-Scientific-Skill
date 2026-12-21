//! Inventory of admitted Word stories and package media.
use super::*;

pub(super) fn inventory(package: Package) -> Result<Value> {
    let mut nodes = Vec::new();
    let mut sections = Vec::new();
    let mut structures = BTreeMap::<String, u64>::new();
    let counted = [
        "tbl",
        "drawing",
        "fldSimple",
        "fldChar",
        "ins",
        "del",
        "commentReference",
        "footnoteReference",
        "endnoteReference",
        "hyperlink",
        "oMath",
    ];
    for member in &package.members {
        if !package.stories.contains(&member.name) {
            continue;
        }
        let root = xml(&member.data)?;
        for (index, node) in root.descendants().filter(|n| is(*n, W, "t")).enumerate() {
            nodes.push(json!({"part":member.name,"index":index,"text":node.text().unwrap_or("")}));
        }
        for node in root.descendants().filter(Node::is_element) {
            const MATH: &str = "http://schemas.openxmlformats.org/officeDocument/2006/math";
            let name = node.tag_name().name();
            if counted.contains(&name)
                && (if name == "oMath" {
                    is(node, MATH, name)
                } else {
                    is(node, W, name)
                })
            {
                *structures.entry(node.tag_name().name().into()).or_default() += 1;
            }
            if is(node, W, "sectPr") {
                let mut geometry = BTreeMap::new();
                for field in ["pgSz", "pgMar", "cols"] {
                    if let Some(element) = child(node, field) {
                        geometry.insert(
                            field,
                            element
                                .attributes()
                                .map(|a| (a.name(), a.value()))
                                .collect::<BTreeMap<_, _>>(),
                        );
                    }
                }
                sections.push(json!({"part":member.name,"geometry_twips":geometry}));
            }
        }
    }
    let related_media: BTreeSet<_> = package
        .relationships
        .iter()
        .filter(|rel| {
            rel["mode"] == "Internal"
                && rel["type"]
                    == "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"
        })
        .filter_map(|rel| rel["resolved"].as_str())
        .collect();
    let media: Vec<_> = package.members.iter()
        .filter(|member| !member.name.ends_with('/')
            && (member.name.starts_with("word/media/") || related_media.contains(member.name.as_str())))
        .map(|member| json!({"part":member.name,"bytes":member.data.len(),"sha256":format!("{:x}",Sha256::digest(&member.data))}))
        .collect();
    Ok(
        json!({"format":"docx","validation":"structural-only","render_status":"not-performed","text_nodes":nodes,"sections":sections,"relationships":package.relationships,"media":media,"structures":structures,"unsupported":package.unsupported}),
    )
}
