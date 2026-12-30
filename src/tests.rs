/// MIT License
///
/// Copyright (c) 2023 Robin Syihab <r@nu.id>
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"),
/// to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
/// and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
/// OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
/// BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF
/// OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
///
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;

use actix_web::{http::StatusCode, test as actix_test, App};
use futures::future::join_all;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::crypto::{
    sign_message, sign_message_sha1, sign_thumbor_url, verify_signature, verify_thumbor_signature,
};
use crate::{
    configure_routes, move_by_hash, nonce, RateLimitMiddleware, EMPTY_SHA1, EMPTY_SHA256,
};

const TEST_KEY: &[u8] = b"crMwNFYF1cPeFqC16h43viK87zSEqlvt";
const TEST_THUMBOR_KEY: &[u8] = b"thumbor_test_security_key_123456";
static INIT_ENV: Once = Once::new();

struct TestDir {
    path: PathBuf,
    dir_index: String,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let base = env::temp_dir().join(format!("rantang_prod_test_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        INIT_ENV.call_once(|| {
            let default_dir =
                env::temp_dir().join(format!("rantang_prod_default_{}", std::process::id()));
            let _ = fs::remove_dir_all(&default_dir);
            fs::create_dir_all(&default_dir).unwrap();
            env::set_var("OUT_DIR", default_dir.to_str().unwrap());
            env::set_var("SECRET_KEY", std::str::from_utf8(TEST_KEY).unwrap());
            env::set_var(
                "THUMBOR_SECRET_KEY",
                std::str::from_utf8(TEST_THUMBOR_KEY).unwrap(),
            );
            env::remove_var("HASH_ALGO");
        });

        let dir_index = format!("T_{}", tag);
        env::set_var(format!("OUT_DIR_{}", dir_index), base.to_str().unwrap());

        Self {
            path: base,
            dir_index,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha1_hex(data: &[u8]) -> String {
    hex::encode(Sha1::digest(data))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn build_multipart_body(
    boundary: &str,
    filename: &str,
    content_type: Option<&str>,
    data: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
            filename
        )
        .as_bytes(),
    );
    if let Some(ct) = content_type {
        body.extend_from_slice(format!("Content-Type: {}\r\n", ct).as_bytes());
    }
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
    body
}

fn build_upload_request(
    uri: &str,
    dir_index: Option<&str>,
    filename: &str,
    content_type: Option<&str>,
    data: &[u8],
    use_sha1_sig: bool,
) -> actix_test::TestRequest {
    let boundary = "rantangboundary123456";
    let body = build_multipart_body(boundary, filename, content_type, data);
    let n = nonce::nonce();
    let sig = if use_sha1_sig {
        sign_message_sha1(TEST_KEY, n.to_string().as_bytes())
    } else {
        sign_message(TEST_KEY, n.to_string().as_bytes())
    };

    let mut req = actix_test::TestRequest::post()
        .uri(uri)
        .insert_header((
            "Content-Type",
            format!("multipart/form-data; boundary={}", boundary),
        ))
        .insert_header(("X-Nonce", n.to_string()))
        .insert_header(("X-Signature", sig));

    if let Some(di) = dir_index {
        req = req.insert_header(("X-Dir-Index", di));
    }

    req.set_payload(body)
}

fn list_tmp_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with(".tmp-") || n.starts_with("tmp-"))
                .unwrap_or(false)
        })
        .collect()
}

#[test]
fn test_sign_and_verify_dual_sha1_and_sha256() {
    let sig256 = sign_message(TEST_KEY, b"world");
    assert_eq!(sig256.len(), 64);
    assert!(verify_signature(TEST_KEY, b"world", &sig256));

    let sig1 = sign_message_sha1(TEST_KEY, b"world");
    assert_eq!(sig1.len(), 40);
    assert!(verify_signature(TEST_KEY, b"world", &sig1));
}

#[test]
fn test_verify_bad_signature() {
    assert!(!verify_signature(TEST_KEY, b"world", "bad_signature"));
    let sig256 = sign_message(TEST_KEY, b"world");
    assert!(!verify_signature(TEST_KEY, b"world2", &sig256));
    let sig1 = sign_message_sha1(TEST_KEY, b"world");
    assert!(!verify_signature(TEST_KEY, b"world2", &sig1));
}

#[test]
fn test_thumbor_signature_sign_and_verify() {
    let path = "512x512/b2aef0530926e51c0223247b8e1b116427c70b86.jpg";
    let sig = sign_thumbor_url(TEST_THUMBOR_KEY, path);
    assert_eq!(sig.len(), 28);
    assert!(sig.ends_with('='));
    assert!(!sig.contains('+'));
    assert!(!sig.contains('/'));
    assert!(verify_thumbor_signature(TEST_THUMBOR_KEY, path, &sig));
    assert!(!verify_thumbor_signature(
        TEST_THUMBOR_KEY,
        "384x512/b2aef0530926e51c0223247b8e1b116427c70b86.jpg",
        &sig
    ));
    assert!(!verify_thumbor_signature(
        TEST_THUMBOR_KEY,
        path,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ));
}

#[test]
fn test_move_by_hash_rejects_empty_and_mismatched_hash() {
    let dir = TestDir::new("MOVE_HASH");

    // 1. Empty file rejected
    let empty_tmp = dir.path().join(".tmp-empty");
    File::create(&empty_tmp).unwrap();
    assert!(move_by_hash(&empty_tmp, "pdf", EMPTY_SHA1, EMPTY_SHA256, false).is_err());
    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA1)).exists());
    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA256)).exists());

    // 2. Mismatched hash rejected
    let payload = b"%PDF-1.4\nhello world\n%%EOF\n";
    let tmp = dir.path().join(".tmp-mismatch");
    {
        let mut f = File::create(&tmp).unwrap();
        f.write_all(payload).unwrap();
        f.sync_all().unwrap();
    }
    let exp1 = sha1_hex(payload);
    let exp256 = sha256_hex(payload);
    assert!(move_by_hash(&tmp, "pdf", "deadbeef", &exp256, false).is_err());
    assert!(move_by_hash(&tmp, "pdf", &exp1, "deadbeef", false).is_err());
    assert!(tmp.exists());

    // 3. Matching hash renames to {sha1}.pdf
    let (got1, got256) = move_by_hash(&tmp, "pdf", &exp1, &exp256, false).unwrap();
    assert_eq!(got1, exp1);
    assert_eq!(got256, exp256);
    assert!(!tmp.exists());
    let stored = fs::read(dir.path().join(format!("{}.pdf", exp1))).unwrap();
    assert_eq!(stored, payload);
}

#[actix_rt::test]
async fn test_upload_multichunk_pdf_sha1_and_view_file_with_etag_304() {
    let dir = TestDir::new("MULTICHUNK");
    let app = actix_test::init_service(App::new().configure(configure_routes)).await;

    // 256 KB PDF payload — mimics Siskader Berita Acara Baiat upload
    let mut payload = b"%PDF-1.4\n".to_vec();
    for i in 0..8192u32 {
        payload.extend_from_slice(format!("line {:08} abcdefghijklmnop\n", i).as_bytes());
    }
    payload.extend_from_slice(b"%%EOF\n");
    let exp1 = sha1_hex(&payload);
    let exp256 = sha256_hex(&payload);
    assert_ne!(exp1, EMPTY_SHA1);

    let req = build_upload_request(
        "/upload",
        Some(&dir.dir_index),
        "Template-Berita_Acara_Baiat-PD-PKPNU-PCNU_Kab-Sidoarjo_Angkatan-30.pdf",
        Some("application/pdf"),
        &payload,
        true, // Siskader HMAC-SHA1
    )
    .to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["sha1"].as_str(), Some(exp1.as_str()));
    assert_eq!(json["sha256"].as_str(), Some(exp256.as_str()));
    assert_eq!(json["extension"].as_str(), Some("pdf"));
    assert_eq!(json["dindex"].as_str(), Some(dir.dir_index.as_str()));

    // Serve back via GET /{dir_lower}/{sha1}.pdf
    let get_uri = format!("/{}/{}.pdf", dir.dir_index.to_lowercase(), exp1);
    let get_resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::get().uri(&get_uri).to_request(),
    )
    .await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "application/pdf"
    );
    assert_eq!(
        get_resp
            .headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap(),
        "inline"
    );
    let etag = get_resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let body = actix_test::read_body(get_resp).await;
    assert_eq!(body.as_ref(), payload.as_slice());

    // Conditional GET with If-None-Match -> 304 Not Modified
    let not_mod = actix_test::call_service(
        &app,
        actix_test::TestRequest::get()
            .uri(&get_uri)
            .insert_header(("If-None-Match", etag))
            .to_request(),
    )
    .await;
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

    // HEAD request works with Content-Length
    let head_resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::with_uri(&get_uri)
            .method(actix_web::http::Method::HEAD)
            .to_request(),
    )
    .await;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get("content-length")
            .unwrap()
            .to_str()
            .unwrap(),
        payload.len().to_string()
    );

    // Missing file returns 404 "File not found"
    let missing_resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::get()
            .uri(&format!("/{}/doesnotexist.pdf", dir.dir_index.to_lowercase()))
            .to_request(),
    )
    .await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(actix_test::read_body(missing_resp).await, "File not found");

    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_upload_small_file_and_special_filenames() {
    let dir = TestDir::new("SMALL");
    let app = actix_test::init_service(App::new().configure(configure_routes)).await;

    let payload = b"hi!\n";
    let exp1 = sha1_hex(payload);

    let req = build_upload_request(
        "/upload",
        Some(&dir.dir_index),
        "Berita Acara (1) %20 final.txt",
        Some("text/plain"),
        payload,
        false, // HMAC-SHA256 also works
    )
    .to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["sha1"].as_str(), Some(exp1.as_str()));
    assert_eq!(json["extension"].as_str(), Some("txt"));
    assert_eq!(
        fs::read(dir.path().join(format!("{}.txt", exp1))).unwrap(),
        payload
    );
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_concurrent_uploads_same_filename_do_not_collide_or_overwrite() {
    let dir = TestDir::new("CONCURRENT");
    let app = actix_test::init_service(App::new().configure(configure_routes)).await;

    // 20 concurrent requests with the exact same filename ("Dokumen 6.pdf")
    let payloads: Vec<Vec<u8>> = (0..20u32)
        .map(|idx| {
            let mut buf = format!("%PDF-1.4\n%doc-{}\n", idx).into_bytes();
            let line = format!("payload-{:02}-xxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", idx);
            for _ in 0..2048 {
                buf.extend_from_slice(line.as_bytes());
            }
            buf.extend_from_slice(b"%%EOF\n");
            buf
        })
        .collect();

    let futs = payloads.iter().map(|p| {
        let req = build_upload_request(
            "/upload",
            Some(&dir.dir_index),
            "Dokumen 6.pdf",
            Some("application/pdf"),
            p,
            true,
        )
        .to_request();
        actix_test::call_service(&app, req)
    });

    let responses = join_all(futs).await;
    assert_eq!(responses.len(), payloads.len());

    for (resp, payload) in responses.into_iter().zip(payloads.iter()) {
        assert_eq!(resp.status(), StatusCode::OK);
        let json: Value = actix_test::read_body_json(resp).await;
        let exp1 = sha1_hex(payload);
        let exp256 = sha256_hex(payload);
        assert_ne!(json["sha1"].as_str(), Some(EMPTY_SHA1));
        assert_eq!(json["sha1"].as_str(), Some(exp1.as_str()));
        assert_eq!(json["sha256"].as_str(), Some(exp256.as_str()));

        let stored = fs::read(dir.path().join(format!("{}.pdf", exp1))).unwrap();
        assert_eq!(&stored, payload);
    }

    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA1)).exists());
    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA256)).exists());
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_upload_empty_file_rejected_400_and_cleans_up_temp() {
    let dir = TestDir::new("EMPTY");
    let app = actix_test::init_service(App::new().configure(configure_routes)).await;

    let req = build_upload_request(
        "/upload",
        Some(&dir.dir_index),
        "empty.pdf",
        Some("application/pdf"),
        b"",
        true,
    )
    .to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["error"].as_str(), Some("Empty file not allowed"));

    assert!(!dir.path().join(format!("{}.pdf", EMPTY_SHA1)).exists());
    assert!(list_tmp_files(dir.path()).is_empty());
}

#[actix_rt::test]
async fn test_upload_image_blob_and_view_thumbor_signed_urls() {
    let _dir = TestDir::new("THUMBOR");
    let app = actix_test::init_service(App::new().configure(configure_routes)).await;

    let png_bytes = fs::read("img/rantang.png").unwrap();
    let png_sha1 = sha1_hex(&png_bytes);

    // Upload PNG as filename="blob" (like nu.id / canvas.toBlob)
    let req = build_upload_request("/image", None, "blob", Some("image/png"), &png_bytes, true)
        .to_request();
    let resp = actix_test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json: Value = actix_test::read_body_json(resp).await;
    assert_eq!(json["sha1"].as_str(), Some(png_sha1.as_str()));
    assert_eq!(json["extension"].as_str(), Some("png"));

    // Serve via Thumbor signed URLs: 512x512, 384x512, 1366x768, and direct /{sig}/{file}
    for prefix in ["512x512/", "384x512/", "1366x768/", ""] {
        let url_path = format!("{}{}.png", prefix, png_sha1);
        let sig = sign_thumbor_url(TEST_THUMBOR_KEY, &url_path);
        let uri = format!("/{}/{}", sig, url_path);
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get().uri(&uri).to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "failed uri: {}", uri);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            "image/png"
        );
        let body = actix_test::read_body(resp).await;
        assert_eq!(body.as_ref(), png_bytes.as_slice());
    }

    // Invalid Thumbor signature -> 400 "Invalid signature."
    let bad_sig_resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::get()
            .uri(&format!("/AAAAAAAAAAAAAAAAAAAAAAAAAAA=/512x512/{}.png", png_sha1))
            .to_request(),
    )
    .await;
    assert_eq!(bad_sig_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        actix_test::read_body(bad_sig_resp).await,
        "Invalid signature."
    );

    // Valid signature for missing image -> 404 "Image not found"
    let missing_path = "512x512/0000000000000000000000000000000000000000.jpg";
    let missing_sig = sign_thumbor_url(TEST_THUMBOR_KEY, missing_path);
    let missing_resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::get()
            .uri(&format!("/{}/{}", missing_sig, missing_path))
            .to_request(),
    )
    .await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(actix_test::read_body(missing_resp).await, "Image not found");

    // Upload blob without Content-Type (defaults to image/jpeg) using real JPG
    let jpg_bytes = fs::read("img/IMG_9211.jpg").unwrap();
    let jpg_sha1 = sha1_hex(&jpg_bytes);
    let jpg_req = build_upload_request("/image", None, "blob", None, &jpg_bytes, true).to_request();
    let jpg_resp = actix_test::call_service(&app, jpg_req).await;
    assert_eq!(jpg_resp.status(), StatusCode::OK);
    let jpg_json: Value = actix_test::read_body_json(jpg_resp).await;
    assert_eq!(jpg_json["sha1"].as_str(), Some(jpg_sha1.as_str()));
    assert_eq!(jpg_json["extension"].as_str(), Some("jpg"));
}

#[actix_rt::test]
async fn test_security_rejects_traversal_bad_sig_and_disallowed_mime() {
    let dir = TestDir::new("SECURITY");
    let app = actix_test::init_service(App::new().configure(configure_routes)).await;

    // 1. Invalid X-Signature -> 400 JSON {"error": "Invalid signature."}
    let boundary = "b1";
    let body = build_multipart_body(boundary, "a.pdf", Some("application/pdf"), b"%PDF-1.4\n");
    let bad_req = actix_test::TestRequest::post()
        .uri("/upload")
        .insert_header(("Content-Type", "multipart/form-data; boundary=b1"))
        .insert_header(("X-Nonce", "1"))
        .insert_header(("X-Signature", "0000000000000000000000000000000000000000"))
        .set_payload(body)
        .to_request();
    let bad_resp = actix_test::call_service(&app, bad_req).await;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    let bad_json: Value = actix_test::read_body_json(bad_resp).await;
    assert_eq!(bad_json["error"].as_str(), Some("Invalid signature."));

    // 2. Path traversal in upload filename -> 400
    let trav_req = build_upload_request(
        "/upload",
        Some(&dir.dir_index),
        "../evil.pdf",
        Some("application/pdf"),
        b"%PDF-1.4\n",
        true,
    )
    .to_request();
    let trav_resp = actix_test::call_service(&app, trav_req).await;
    assert_eq!(trav_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Disallowed MIME (.svg / .sh) -> 400
    let svg_req = build_upload_request(
        "/upload",
        Some(&dir.dir_index),
        "xss.svg",
        Some("image/svg+xml"),
        b"<svg/>",
        true,
    )
    .to_request();
    let svg_resp = actix_test::call_service(&app, svg_req).await;
    assert_eq!(svg_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Path traversal on GET /dir/..%2F.env -> 400
    let get_trav = actix_test::call_service(
        &app,
        actix_test::TestRequest::get()
            .uri(&format!("/{}/..%2F.env", dir.dir_index.to_lowercase()))
            .to_request(),
    )
    .await;
    assert_eq!(get_trav.status(), StatusCode::BAD_REQUEST);
}

#[actix_rt::test]
async fn test_rate_limiter_uses_forwarded_ip_and_allows_get_bursts() {
    let dir = TestDir::new("RATELIMIT");
    let limiter = RateLimitMiddleware::new(2, Duration::from_secs(60));
    let app = actix_test::init_service(
        App::new()
            .wrap(limiter)
            .configure(configure_routes),
    )
    .await;

    // 10 GET requests from same IP are never throttled
    for _ in 0..10 {
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/get_nonce")
                .insert_header(("CF-Connecting-IP", "203.0.113.10"))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 2 POST uploads from Client A succeed, 3rd returns 429
    for i in 0..3u8 {
        let req = build_upload_request(
            "/upload",
            Some(&dir.dir_index),
            "note.txt",
            Some("text/plain"),
            &[b'a' + i, b'\n'],
            true,
        )
        .insert_header(("CF-Connecting-IP", "203.0.113.10"))
        .to_request();
        let resp = actix_test::call_service(&app, req).await;
        if i < 2 {
            assert_eq!(resp.status(), StatusCode::OK);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    // Client B behind same proxy still has its own independent quota
    let req_b = build_upload_request(
        "/upload",
        Some(&dir.dir_index),
        "note.txt",
        Some("text/plain"),
        b"client b\n",
        true,
    )
    .insert_header(("CF-Connecting-IP", "203.0.113.20"))
    .to_request();
    let resp_b = actix_test::call_service(&app, req_b).await;
    assert_eq!(resp_b.status(), StatusCode::OK);
}
