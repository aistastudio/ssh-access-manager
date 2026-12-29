use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};

pub(crate) fn fingerprint(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|s| {
        s.len() == 43
            && STANDARD_NO_PAD
                .decode(s)
                .is_ok_and(|bytes| bytes.len() == 32 && STANDARD_NO_PAD.encode(&bytes) == s)
    })
}
