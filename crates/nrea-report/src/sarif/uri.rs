pub(crate) fn artifact_uri(path: &str) -> Option<String> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut uri = String::with_capacity(path.len());
    for component in path.split(['/', '\\']) {
        if component.is_empty()
            || component.ends_with(['.', ' '])
            || component.contains(':')
            || component.chars().any(char::is_control)
        {
            return None;
        }
        if !uri.is_empty() {
            uri.push('/');
        }
        for byte in component.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                uri.push(char::from(byte));
            } else {
                uri.push('%');
                uri.push(char::from(HEX[usize::from(byte >> 4)]));
                uri.push(char::from(HEX[usize::from(byte & 15)]));
            }
        }
    }
    Some(uri)
}

#[cfg(test)]
mod tests {
    use super::artifact_uri;

    #[test]
    fn relative_paths_preserve_structure_and_unreserved_bytes() {
        for path in ["src/v1.0/old-file_~.rs", r"src\v1.0\old-file_~.rs"] {
            assert_eq!(
                artifact_uri(path).as_deref(),
                Some("src/v1.0/old-file_~.rs")
            );
        }
    }

    #[test]
    fn escapes_utf8_and_uri_syntax_as_literal_data() {
        assert_eq!(
            artifact_uri("site/δ #?%+&.js").as_deref(),
            Some("site/%CE%B4%20%23%3F%25%2B%26.js")
        );
        assert_eq!(
            artifact_uri("a.jar!src/price%2Ffile").as_deref(),
            Some("a.jar%21src/price%252Ffile")
        );
        assert_ne!(artifact_uri("file%20a"), artifact_uri("file a"));
    }

    #[test]
    fn omits_nonrelative_or_ambiguous_locations() {
        for path in [
            "",
            ".",
            "../file",
            "dir/./file",
            "dir/..",
            "dir//file",
            "dir/",
            "/file",
            r"C:\src\file",
            r"\\share\file",
            "file:relative",
            "bad\nname",
            "dir. /file",
        ] {
            assert_eq!(artifact_uri(path), None, "{path:?}");
        }
    }
}
