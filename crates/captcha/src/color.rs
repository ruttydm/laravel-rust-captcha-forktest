//! Colour strings as PHP's Intervention Image reads them: hex with or without `#` (3, 4, 6 or 8 digits),
//! `rgb(r, g, b)` and `rgba(r, g, b, a)`.

/// An RGBA colour.
pub type Rgba = [u8; 4];

/// Parses a colour, or `None` when the string isn't one.
#[must_use]
pub fn parse(input: &str) -> Option<Rgba> {
    let s = input.trim();
    if let Some(inner) = s
        .strip_prefix("rgba(")
        .or_else(|| s.strip_prefix("rgb("))
        .and_then(|r| r.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        let channel = |p: &str| p.parse::<u8>().ok();
        return match parts.as_slice() {
            [r, g, b] => Some([channel(r)?, channel(g)?, channel(b)?, 255]),
            [r, g, b, a] => {
                let alpha: f32 = a.parse().ok()?;
                if !(0.0..=1.0).contains(&alpha) {
                    return None;
                }
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                Some([channel(r)?, channel(g)?, channel(b)?, (alpha * 255.0).round() as u8])
            }
            _ => None,
        };
    }
    let hex = s.strip_prefix('#').unwrap_or(s);
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let nibble = |i: usize| u8::from_str_radix(&hex[i..=i], 16).ok().map(|n| n * 17);
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
    match hex.len() {
        3 => Some([nibble(0)?, nibble(1)?, nibble(2)?, 255]),
        4 => Some([nibble(0)?, nibble(1)?, nibble(2)?, nibble(3)?]),
        6 => Some([byte(0)?, byte(2)?, byte(4)?, 255]),
        8 => Some([byte(0)?, byte(2)?, byte(4)?, byte(6)?]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn reads_php_colours() {
        assert_eq!(parse("ff00ff"), Some([255, 0, 255, 255]));
        assert_eq!(parse("#28faef"), Some([0x28, 0xfa, 0xef, 255]));
        assert_eq!(parse("#fff"), Some([255, 255, 255, 255]));
        assert_eq!(parse("rgb(1, 2, 3)"), Some([1, 2, 3, 255]));
        assert_eq!(parse("rgba(1,2,3,0)"), Some([1, 2, 3, 0]));
        assert_eq!(parse("#ggg"), None);
        assert_eq!(parse("red"), None);
    }
}
