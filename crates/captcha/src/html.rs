//! Escaped HTML for `captcha_img` and `captcha_field`.

/// Escapes text for an HTML attribute value or element content.
#[must_use]
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#039;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Whether an attribute name is safe on an `<img>`: letters, digits, `-` and `_` (and `data-*`,
/// `aria-*`), but no event handlers (`on*`) and none that load or style content (`src`, `srcset`,
/// `style`, `formaction`).
#[must_use]
pub fn safe_attribute(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !lower.starts_with("on")
        && !matches!(
            lower.as_str(),
            "src" | "srcset" | "style" | "formaction" | "href" | "xlink:href"
        )
}

/// `<img src="…" attrs…>`, with values escaped, unsafe names dropped and `alt="captcha"` added when the
/// caller gives no `alt`.
pub fn img_tag<'a, I>(src: &str, attrs: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut tag = format!("<img src=\"{}\"", escape(src));
    let mut has_alt = false;
    for (name, value) in attrs {
        if !safe_attribute(name) {
            if !name.eq_ignore_ascii_case("src") {
                tracing::warn!(attribute = name, "captcha_img dropped an unsafe attribute");
            }
            continue;
        }
        has_alt |= name.eq_ignore_ascii_case("alt");
        tag.push_str(&format!(" {name}=\"{}\"", escape(value)));
    }
    if !has_alt {
        tag.push_str(" alt=\"captcha\"");
    }
    tag.push('>');
    tag
}

#[cfg(test)]
mod tests {
    use super::img_tag;

    #[test]
    fn escapes_and_filters_like_the_fixture() {
        let tag = img_tag(
            "http://localhost/captcha/flat?x",
            [
                ("src", "evil"),
                ("alt", "a\"b<c"),
                ("class", "x"),
                ("onerror", "alert(1)"),
            ],
        );
        assert_eq!(
            tag,
            "<img src=\"http://localhost/captcha/flat?x\" alt=\"a&quot;b&lt;c\" class=\"x\">"
        );
        assert_eq!(img_tag("/c", []), "<img src=\"/c\" alt=\"captcha\">");
    }
}
