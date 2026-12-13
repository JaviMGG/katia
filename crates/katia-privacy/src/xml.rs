//! Extraction of text values and attribute values from XML (XMP packets, OOXML docProps).
//!
//! Element names are reported with their qualified prefix (e.g. `dc:creator`). Text that sits
//! inside `rdf:` containers (`rdf:Seq`, `rdf:li`, ...) is attributed to the nearest named element.

use quick_xml::XmlVersion;
use quick_xml::escape::unescape;
use quick_xml::events::Event;
use quick_xml::reader::Reader;

/// Upper bound on leaves returned from one document.
pub const MAX_LEAVES: usize = 2_000;

/// One value found in XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlLeaf {
    pub name: String,
    pub value: String,
    /// True when the value was an attribute rather than element text.
    pub attribute: bool,
}

/// Parses `xml` and returns its non-empty text and attribute values.
///
/// Text is accumulated between element boundaries, because entity references (`&amp;`) arrive as
/// separate events and must be joined before they are unescaped.
pub fn leaves(xml: &str) -> Result<Vec<XmlLeaf>, String> {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<String> = Vec::new();
    let mut pending = String::new();
    let mut out: Vec<XmlLeaf> = Vec::new();

    loop {
        let event = reader
            .read_event()
            .map_err(|_| "XML no válido".to_string())?;
        match event {
            Event::Start(start) => {
                flush(&mut pending, &stack, &mut out)?;
                let name = start.name().as_ref().to_string();
                collect_attributes(&start, &mut out)?;
                stack.push(name);
            }
            Event::Empty(start) => {
                flush(&mut pending, &stack, &mut out)?;
                collect_attributes(&start, &mut out)?;
            }
            Event::End(_) => {
                flush(&mut pending, &stack, &mut out)?;
                stack.pop();
            }
            Event::Text(text) => pending.push_str(&text.xml10_content()),
            Event::GeneralRef(reference) => {
                pending.push('&');
                pending.push_str(&reference);
                pending.push(';');
            }
            Event::Eof => break,
            _ => {}
        }
        if out.len() >= MAX_LEAVES {
            break;
        }
    }
    flush(&mut pending, &stack, &mut out)?;
    out.truncate(MAX_LEAVES);
    Ok(out)
}

/// Emits the accumulated text as a leaf of the nearest named element.
fn flush(pending: &mut String, stack: &[String], out: &mut Vec<XmlLeaf>) -> Result<(), String> {
    if pending.trim().is_empty() {
        pending.clear();
        return Ok(());
    }
    let decoded = unescape(pending.as_str())
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| pending.trim().to_string());
    pending.clear();
    if let Some(name) = nearest_named(stack)
        && out.len() < MAX_LEAVES
    {
        out.push(XmlLeaf {
            name: name.to_string(),
            value: decoded,
            attribute: false,
        });
    }
    Ok(())
}

fn collect_attributes(
    start: &quick_xml::events::BytesStart<'_>,
    out: &mut Vec<XmlLeaf>,
) -> Result<(), String> {
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| "atributo XML no válido".to_string())?;
        let key = attribute.key.as_ref().to_string();
        if key.starts_with("xmlns") || key.starts_with("rdf:") || key.starts_with("xml:") {
            continue;
        }
        if key.starts_with("xsi:") {
            continue;
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| "valor de atributo no válido".to_string())?
            .trim()
            .to_string();
        if !value.is_empty() && out.len() < MAX_LEAVES {
            out.push(XmlLeaf {
                name: key,
                value,
                attribute: true,
            });
        }
    }
    Ok(())
}

fn nearest_named(stack: &[String]) -> Option<&str> {
    stack
        .iter()
        .rev()
        .find(|name| !(name.starts_with("rdf:") || name.starts_with("x:")))
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_text_under_containers_and_attributes() {
        let xml = r#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" exif:GPSLatitude="41,24N" xmlns:dc="http://purl.org/dc/elements/1.1/">
            <dc:creator><rdf:Seq><rdf:li>Ana Lopez</rdf:li></rdf:Seq></dc:creator>
            <xmp:CreatorTool>Camera &amp; Co</xmp:CreatorTool>
        </rdf:Description></rdf:RDF></x:xmpmeta>"#;
        let leaves = leaves(xml).expect("valid xml");
        assert!(
            leaves
                .iter()
                .any(|l| l.name == "dc:creator" && l.value == "Ana Lopez")
        );
        assert!(
            leaves
                .iter()
                .any(|l| l.name == "xmp:CreatorTool" && l.value == "Camera & Co")
        );
        assert!(
            leaves
                .iter()
                .any(|l| l.name == "exif:GPSLatitude" && l.attribute && l.value == "41,24N")
        );
    }

    #[test]
    fn rejects_malformed_xml() {
        assert!(leaves("<a><b></a>").is_err());
    }
}
