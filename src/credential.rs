use std::fmt;

use zeroize::Zeroizing;

/// A secret byte string that is wiped on drop and never printed.
#[derive(Clone)]
pub struct Credential(Zeroizing<Vec<u8>>);

impl Credential {
    /// Wraps `bytes`; the buffer is zeroized when the last owner drops it.
    pub fn new(bytes: Vec<u8>) -> Credential {
        Credential(Zeroizing::new(bytes))
    }

    /// Borrows the secret bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(redacted)")
    }
}

/// Equality is for tests and consumer lookups, not constant-time.
impl PartialEq for Credential {
    fn eq(&self, other: &Credential) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_bytes() {
        let c = Credential::new(b"s3cret".to_vec());
        let shown = format!("{c:?}");
        assert_eq!(shown, "Credential(redacted)");
        assert!(!shown.contains("s3cret"));
    }

    #[test]
    fn expose_returns_the_bytes() {
        assert_eq!(Credential::new(b"s3cret".to_vec()).expose(), b"s3cret");
    }

    #[test]
    fn clone_is_equal() {
        let c = Credential::new(b"s3cret".to_vec());
        assert_eq!(c.clone(), c);
        assert_ne!(Credential::new(b"other".to_vec()), c);
    }
}
