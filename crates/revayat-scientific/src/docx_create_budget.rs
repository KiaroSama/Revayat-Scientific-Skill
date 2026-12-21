//! Uncompressed creation limits, reserved before appending package data.
use super::*;

pub(super) struct CreationBudget {
    members: usize,
    bytes: u64,
    xml_limit: usize,
}
impl Default for CreationBudget {
    fn default() -> Self {
        Self {
            members: 4096,
            bytes: MAX_TOTAL,
            xml_limit: MAX_XML,
        }
    }
}

impl CreationBudget {
    #[cfg(test)]
    pub(super) fn reduced(members: usize, bytes: u64, xml_limit: usize) -> Self {
        Self {
            members,
            bytes,
            xml_limit,
        }
    }

    pub(super) fn member(&mut self, size: u64, xml: bool) -> Result<()> {
        ensure!(
            size <= if xml {
                self.xml_limit as u64
            } else {
                MAX_MEMBER
            },
            "DOCX member exceeds creation byte limit"
        );
        ensure!(self.members > 0, "DOCX exceeds creation member count");
        self.reserve(size)?;
        self.members -= 1;
        Ok(())
    }

    fn reserve(&mut self, size: u64) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_sub(size)
            .context("DOCX exceeds creation byte budget")?;
        Ok(())
    }

    pub(super) fn append(&mut self, xml: &mut String, value: &str, overhead: usize) -> Result<()> {
        ensure!(
            xml.len()
                .checked_add(value.len())
                .and_then(|size| size.checked_add(overhead))
                .is_some_and(|size| size <= self.xml_limit),
            "XML part exceeds 16 MiB limit"
        );
        self.reserve(value.len() as u64)?;
        xml.push_str(value);
        Ok(())
    }
}

pub(super) fn push_xml(xml: &mut String, value: &str, limit: usize) -> Result<()> {
    ensure!(
        xml.len()
            .checked_add(value.len())
            .is_some_and(|size| size <= limit),
        "XML part exceeds 16 MiB limit"
    );
    xml.push_str(value);
    Ok(())
}

#[cfg(test)]
#[test]
fn creation_budget_reserves_member_count_xml_and_total_before_append() {
    let mut count = CreationBudget::reduced(1, 100, MAX_XML);
    count.member(10, true).unwrap();
    assert!(count.member(1, false).is_err());
    let mut bytes = CreationBudget::reduced(4, 10, MAX_XML);
    bytes.member(4, true).unwrap();
    bytes.member(6, false).unwrap();
    assert!(bytes.member(6, false).is_err());
    let mut budget = CreationBudget::reduced(4, 4, MAX_XML);
    let mut xml = String::new();
    budget.append(&mut xml, "abcd", MAX_XML - 4).unwrap();
    assert!(budget.append(&mut xml, "x", MAX_XML - 4).is_err());
    assert_eq!(xml, "abcd");
}
