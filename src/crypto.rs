/// MIT License
///
/// Copyright (c) 2023 Robin Syihab <r@nu.id>
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"),
/// to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
/// and/or sell copies of the Software and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
/// OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
/// BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF
/// OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
use std::{
    fs::File,
    io::{self, Read},
};

use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Verifies either an HMAC-SHA256 (64 hex chars) or legacy HMAC-SHA1 (40 hex chars) signature.
pub(crate) fn verify_signature(key: &[u8], message: &[u8], signature: &str) -> bool {
    let provided_signature = match hex::decode(signature) {
        Ok(sig) => sig,
        Err(_) => return false,
    };

    match provided_signature.len() {
        32 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(key).expect("HMAC can take key of any size");
            mac.update(message);
            mac.verify_slice(provided_signature.as_slice()).is_ok()
        }
        20 => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(key).expect("HMAC can take key of any size");
            mac.update(message);
            mac.verify_slice(provided_signature.as_slice()).is_ok()
        }
        _ => false,
    }
}

#[allow(dead_code)]
pub(crate) fn sign_message(key: &[u8], message: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(message);
    let signature = mac.finalize();
    hex::encode(signature.into_bytes())
}

#[allow(dead_code)]
pub(crate) fn sign_message_sha1(key: &[u8], message: &[u8]) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(message);
    let signature = mac.finalize();
    hex::encode(signature.into_bytes())
}

/// Computes URL-safe Base64 HMAC-SHA1 signature compatible with Thumbor.
#[allow(dead_code)]
pub(crate) fn sign_thumbor_url(secret_key: &[u8], url_path: &str) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret_key).expect("HMAC can take key of any size");
    mac.update(url_path.as_bytes());
    let digest = mac.finalize().into_bytes();
    base64::engine::general_purpose::URL_SAFE.encode(digest)
}

/// Verifies a Thumbor URL-safe Base64 HMAC-SHA1 signature in constant time.
pub(crate) fn verify_thumbor_signature(
    secret_key: &[u8],
    url_path: &str,
    provided_sig: &str,
) -> bool {
    let decoded = match base64::engine::general_purpose::URL_SAFE.decode(provided_sig) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let mut mac = Hmac::<Sha1>::new_from_slice(secret_key).expect("HMAC can take key of any size");
    mac.update(url_path.as_bytes());
    mac.verify_slice(&decoded).is_ok()
}

/// Computes both SHA-1 and SHA-256 hex digests of a file in a single sequential pass.
pub(crate) fn get_sha1_and_sha256_file(file: &mut File) -> Result<(String, String), io::Error> {
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut buf = [0u8; 8192];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha1.update(&buf[..n]);
        sha256.update(&buf[..n]);
    }

    Ok((
        hex::encode(sha1.finalize()),
        hex::encode(sha256.finalize()),
    ))
}

/// Function to get SHA256 hash of file
#[allow(dead_code)]
pub(crate) fn get_sha256_file(file: &mut File) -> Result<String, io::Error> {
    let (_, sha256) = get_sha1_and_sha256_file(file)?;
    Ok(sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_hash() {
        let mut file = File::open("img/IMG_9211.jpg").unwrap();
        let (sha1_hash, sha256_hash) = get_sha1_and_sha256_file(&mut file).unwrap();
        assert_eq!(sha1_hash.len(), 40); // SHA-1 produces 40 hex characters
        assert_eq!(sha256_hash.len(), 64); // SHA-256 produces 64 hex characters
    }
}
