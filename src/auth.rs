use crate::config::Credentials;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Compare without an early exit on the first differing byte.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn expected_basic(creds: &Credentials) -> String {
    base64_encode(format!("{}:{}", creds.user, creds.pass).as_bytes())
}

pub fn check_basic(header: &str, creds: &Credentials) -> bool {
    let Some((scheme, value)) = header.split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("basic")
        && ct_eq(value.trim().as_bytes(), expected_basic(creds).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Credentials;

    #[test]
    fn base64_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
    }

    #[test]
    fn basic_auth_is_case_insensitive() {
        let creds = Credentials {
            user: "ann".into(),
            pass: "secret".into(),
        };
        assert!(check_basic("Basic YW5uOnNlY3JldA==", &creds));
        assert!(check_basic("basic YW5uOnNlY3JldA==", &creds));
        assert!(!check_basic("Basic YW5uOndyb25n", &creds));
    }
}
