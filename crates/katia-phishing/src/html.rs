//! HTML inspection as TEXT. The document is parsed, never rendered, and no resource is fetched.
//!
//! Extracts: visible text (scripts and styles excluded), anchors (href and visible text),
//! remote resource references, and forms that ask for a password.

use scraper::{Html, Node, Selector};

/// Elements whose text is not shown to the reader.
const HIDDEN_ELEMENTS: &[&str] = &["script", "style", "noscript", "template", "head"];

/// One `<a href>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub href: String,
    pub text: String,
}

/// Everything KATIA reads from an HTML body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtmlView {
    pub visible_text: String,
    pub anchors: Vec<Anchor>,
    /// Absolute http(s) or protocol-relative URLs of images, frames, scripts and stylesheets.
    pub resources: Vec<String>,
    pub password_form: bool,
    pub form_actions: Vec<String>,
}

/// Whether the text contains markup that makes it worth parsing as HTML.
pub fn looks_like_html(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "<a ",
        "<a>",
        "<html",
        "<body",
        "<img",
        "<form",
        "<!doctype html",
        "<table",
        "<div",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn is_remote(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//")
}

/// Parses an HTML document into a [`HtmlView`]. Never performs a network request.
pub fn parse(html: &str) -> HtmlView {
    let document = Html::parse_document(html);
    let mut view = HtmlView::default();

    for node in document.tree.root().descendants() {
        let Node::Text(text) = node.value() else {
            continue;
        };
        let hidden = node.ancestors().any(|ancestor| {
            matches!(ancestor.value(), Node::Element(element) if HIDDEN_ELEMENTS.contains(&element.name()))
        });
        if !hidden {
            view.visible_text.push_str(&text.text);
            view.visible_text.push(' ');
        }
    }

    if let Ok(selector) = Selector::parse("a[href]") {
        for element in document.select(&selector) {
            let href = element
                .value()
                .attr("href")
                .unwrap_or_default()
                .trim()
                .to_string();
            let text: String = element.text().collect();
            view.anchors.push(Anchor {
                href,
                text: crate::text::squash(&text),
            });
        }
    }

    if let Ok(selector) = Selector::parse(
        "img[src], iframe[src], script[src], source[src], link[rel~=stylesheet][href]",
    ) {
        for element in document.select(&selector) {
            let value = element
                .value()
                .attr("src")
                .or_else(|| element.value().attr("href"))
                .unwrap_or_default()
                .trim();
            if is_remote(value) {
                view.resources.push(value.to_string());
            }
        }
    }

    if let (Ok(form_selector), Ok(password_selector)) = (
        Selector::parse("form"),
        Selector::parse("input[type=password]"),
    ) {
        for form in document.select(&form_selector) {
            if form.select(&password_selector).next().is_some() {
                view.password_form = true;
                if let Some(action) = form.value().attr("action") {
                    view.form_actions.push(action.trim().to_string());
                }
            }
        }
    }

    view.visible_text = crate::text::squash(&view.visible_text);
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_anchors_resources_and_password_form() {
        let html = r#"<html><head><style>p{}</style><script>var x="urgente";</script></head>
            <body><p>Pulse <a href="https://evil.example.xyz/login">www.bbva.es</a></p>
            <img src="https://tracker.example.com/px.gif">
            <form action="https://collect.example.net/post"><input type="password" name="p"></form>
            </body></html>"#;
        let view = parse(html);
        assert_eq!(view.anchors.len(), 1);
        assert_eq!(view.anchors[0].text, "www.bbva.es");
        assert_eq!(view.anchors[0].href, "https://evil.example.xyz/login");
        assert_eq!(view.resources, vec!["https://tracker.example.com/px.gif"]);
        assert!(view.password_form);
        assert_eq!(view.form_actions, vec!["https://collect.example.net/post"]);
        assert!(
            !view.visible_text.contains("urgente"),
            "script text must be hidden"
        );
        assert!(view.visible_text.contains("Pulse"));
    }

    #[test]
    fn detects_markup() {
        assert!(looks_like_html("Hola <a href='x'>aquí</a>"));
        assert!(!looks_like_html("Hola, ¿cómo estás? a < b"));
    }
}
