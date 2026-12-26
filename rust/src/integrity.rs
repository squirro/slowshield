//! Streaming digests. Mirrors src/slowshield/integrity.py.

use aws_lc_rs::digest;

#[derive(Clone, Debug, Default)]
pub struct Expected {
    pub sha256: Option<String>,      // hex, from the registry's index
    pub tofu_sha256: Option<String>, // hex, the fingerprint of the bytes first served
    pub blake2b_256: Option<String>, // hex, PyPI's path
    pub sha512: Option<Vec<u8>>,
    pub sha1: Option<String>,
    pub size: Option<u64>,
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes.iter().flat_map(|b| [DIGITS[usize::from(b >> 4)] as char, DIGITS[usize::from(b & 15)] as char]).collect()
}

/// 32 bytes from 64 hex digits of either case.
pub fn unhex32(text: &str) -> Option<[u8; 32]> {
    let b = text.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0; 32];
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

pub struct Verifier {
    expected: Expected,
    sha256: digest::Context,
    blake: Option<blake2b_simd::State>,
    sha512: Option<digest::Context>,
    sha1: Option<digest::Context>,
    size: u64,
}

pub struct Outcome {
    pub sha256: String,
    pub size: u64,
    pub problems: Vec<String>, // empty when every expectation holds
    pub tofu_mismatch: bool,
}

impl Verifier {
    pub fn new(expected: Expected) -> Self {
        Verifier {
            sha256: digest::Context::new(&digest::SHA256),
            blake: expected.blake2b_256.as_ref().map(|_| blake2b_simd::Params::new().hash_length(32).to_state()),
            sha512: expected.sha512.as_ref().map(|_| digest::Context::new(&digest::SHA512)),
            sha1: (expected.sha512.is_none() && expected.sha1.is_some())
                .then(|| digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY)),
            size: 0,
            expected,
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.size += chunk.len() as u64;
        self.sha256.update(chunk);
        if let Some(h) = &mut self.blake {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha512 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha1 {
            h.update(chunk);
        }
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn finish(self) -> Outcome {
        let e = &self.expected;
        let sha256 = hex(self.sha256.finish().as_ref());
        let mut problems = Vec::new();
        if let Some(size) = e.size.filter(|s| *s != self.size) {
            problems.push(format!("size {} != expected {size}", self.size));
        }
        if e.sha256.as_ref().is_some_and(|want| !want.eq_ignore_ascii_case(&sha256)) {
            problems.push("sha256 does not match the upstream index".to_owned());
        }
        if let (Some(want), Some(h)) = (&e.blake2b_256, &self.blake)
            && *want != h.finalize().to_hex().as_str()
        {
            problems.push("blake2b-256 does not match the artifact path".to_owned());
        }
        if let (Some(want), Some(h)) = (&e.sha512, self.sha512)
            && want.as_slice() != h.finish().as_ref()
        {
            problems.push("sha512 does not match the registry digest".to_owned());
        }
        if let (Some(want), Some(h)) = (&e.sha1, self.sha1)
            && !want.eq_ignore_ascii_case(&hex(h.finish().as_ref()))
        {
            problems.push("sha1 does not match dist.shasum".to_owned());
        }
        let tofu_mismatch = e.tofu_sha256.as_ref().is_some_and(|want| *want != sha256);
        Outcome { sha256, size: self.size, problems, tofu_mismatch }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn matches_and_mismatches() {
        let good = Expected {
            sha256: Some(ABC.to_uppercase()),
            blake2b_256: Some("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319".into()),
            sha1: Some("a9993e364706816aba3e25717850c26c9cd0d89d".into()),
            size: Some(3),
            tofu_sha256: Some(ABC.into()),
            sha512: None,
        };
        let check = |e: Expected, body: &[u8]| {
            let mut v = Verifier::new(e);
            v.update(body);
            v.finish()
        };
        let ok = check(good.clone(), b"abc");
        assert!(ok.problems.is_empty() && !ok.tofu_mismatch && ok.sha256 == ABC);
        let bad = check(good, b"abd");
        assert_eq!(bad.problems.len(), 3);
        assert!(bad.tofu_mismatch);
        assert_eq!(check(Expected { size: Some(4), ..Default::default() }, b"abc").problems.len(), 1);
        assert_eq!(check(Expected { sha512: Some(vec![0; 64]), ..Default::default() }, b"abc").problems.len(), 1);
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(hex(&unhex32(ABC).unwrap()), ABC);
        assert!(unhex32("zz").is_none() && unhex32(&"g".repeat(64)).is_none());
    }
}
