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
use actix_cors::Cors;
use actix_error::ErrorBadRequest;
use actix_multipart::Multipart;
use actix_web::{
    body::EitherBody,
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error as actix_error, guard, http::Method, middleware, web, App, HttpRequest, HttpResponse,
    HttpServer,
};
use anyhow::Result;
use clap::Parser;
use dotenvy::dotenv;
use error::{to_str_err, ApiResult, MyError};
use futures::{StreamExt, TryStreamExt};
use image::ImageFormat;
use log::debug;
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::future::{ready, Future, Ready};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, io};

use crate::error::img_error;
use crate::rate_limiter::RateLimiter;

mod error;
#[cfg(test)]
mod tests;

mod crypto;
mod nonce;
mod rate_limiter;

/// SHA-1 hex digest of empty (0-byte) input.
const EMPTY_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
/// SHA-256 hex digest of empty (0-byte) input.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII guard that removes a temporary upload file unless explicitly disarmed after rename.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn is_safe_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= 255
        && !filename.contains('/')
        && !filename.contains('\\')
        && !filename.contains("..")
        && !filename.starts_with('.')
        && !filename.contains('\0')
}

fn use_sha256_filename() -> bool {
    env::var("HASH_ALGO")
        .ok()
        .map(|v| v.trim().eq_ignore_ascii_case("sha256"))
        .unwrap_or(false)
}

fn create_unique_temp_file(out_dir: &str) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for _ in 0..16 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(out_dir).join(format!(".tmp-{}-{}-{}", pid, nanos, seq));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Failed to allocate unique temporary file",
    ))
}

fn detect_allowed_image_extension(head: &[u8]) -> Result<&'static str, MyError> {
    let format = image::guess_format(head).map_err(img_error)?;
    match format {
        ImageFormat::Png => Ok("png"),
        ImageFormat::Jpeg => Ok("jpg"),
        ImageFormat::Gif => Ok("gif"),
        ImageFormat::WebP => Ok("webp"),
        _ => Err(
            ErrorBadRequest("Invalid image format. Must be JPEG, PNG, GIF, or WebP.").into(),
        ),
    }
}

/// Gets the header value from an [`HttpRequest`](HttpRequest) object.
pub(crate) fn get_header_value<'a>(key: &str, req: &'a HttpRequest) -> Result<&'a str, MyError> {
    let value = req
        .headers()
        .get(key)
        .ok_or_else(|| ErrorBadRequest(format!("No {} header", key)))?
        .to_str()
        .map_err(to_str_err)?;

    if value.is_empty() {
        return Err(ErrorBadRequest(format!("{} header is empty", key)).into());
    }

    Ok(value)
}

/// Verifies a signature (HMAC-SHA1 or HMAC-SHA256) against a range of nonces using a secret key.
fn verify_signature_nonce_range(secret_key: &str, nonce: &[u64], signature: &str) -> bool {
    for n in nonce {
        if crypto::verify_signature(
            secret_key.as_bytes(),
            (*n).to_string().as_bytes(),
            signature,
        ) {
            return true;
        }
    }
    false
}

async fn save_file(req: HttpRequest, mut payload: Multipart) -> ApiResult {
    let mut save_result: Result<(), io::Error> = Ok(());
    let max_size = 20 * 1024 * 1024; // 20mb

    // Define allowed MIME types (include image/jpg alias used by some mobile/legacy clients)
    let allowed_mime_types = [
        "image/jpeg",
        "image/jpg",
        "image/png",
        "image/gif",
        "image/webp",
        "application/pdf",
        "text/plain",
        "application/json",
    ];

    let mut out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let secret_key = env::var("SECRET_KEY").expect("SECRET_KEY not set");

    let signature = get_header_value("X-Signature", &req)?.trim();
    debug!("[client] signature: {}", signature);
    let nonce_from_client = get_header_value("X-Nonce", &req)?.trim();
    let nonce = nonce::nonce();

    debug!(
        "NONCE: client <> server - {} <> {}",
        nonce_from_client, nonce
    );

    let nonce_range: [u64; 3] = [nonce - 1, nonce, nonce + 1];

    if !verify_signature_nonce_range(&secret_key, &nonce_range, signature) {
        return Err(ErrorBadRequest("Invalid signature.").into());
    }

    let dir_index = if let Ok(dir_index) = get_header_value("X-Dir-Index", &req) {
        debug!("client req dir_index: {}", dir_index);

        // Validate dir_index to prevent injection attacks
        if !dir_index
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || dir_index.is_empty()
            || dir_index.len() > 32
        {
            return Err(ErrorBadRequest("Invalid directory index.").into());
        }

        out_dir = env::var(format!("OUT_DIR_{}", dir_index))
            .map_err(|_| ErrorBadRequest(format!("Unknown dir index: {}", dir_index)))?;

        // Validate the resolved directory path
        let out_dir_path = Path::new(&out_dir);
        if !out_dir_path.exists() || !out_dir_path.is_dir() {
            return Err(ErrorBadRequest("Invalid output directory.").into());
        }

        Some(dir_index)
    } else {
        None
    };

    let mut tmp_guard: Option<TempFileGuard> = None;
    let mut extension: Option<String> = None;
    let mut mime_type: Option<mime_guess::Mime> = None;
    let mut streamed_hashes: Option<(String, String)> = None;
    let mut written_len: usize = 0;

    if let Ok(Some(mut field)) = payload.try_next().await {
        debug!("field: {:?}", &field);
        let content = field.content_disposition();
        let filename = content
            .get_filename()
            .ok_or_else(|| ErrorBadRequest("No filename in content disposition"))?;

        debug!("filename: {}", filename);

        if !is_safe_filename(filename) {
            return Err(ErrorBadRequest("Invalid filename.").into());
        }

        let filename = filename.to_owned();

        if filename == "blob" {
            let content_type = field
                .content_type()
                .map(|m| m.essence_str())
                .unwrap_or("image/jpeg");
            debug!("content_type: {}", content_type);
            mime_type = content_type.parse().ok();
        } else {
            mime_type = Some(mime_guess::from_path(&filename).first_or_octet_stream());
        }

        debug!("mime_type: {:?}", mime_type);

        // Validate MIME type
        let mime = mime_type
            .as_ref()
            .ok_or_else(|| ErrorBadRequest("Invalid or unsupported MIME type"))?;
        let mime_str = mime.essence_str();
        if !allowed_mime_types.contains(&mime_str) {
            return Err(ErrorBadRequest(format!("File type '{}' is not allowed", mime_str)).into());
        }

        let is_image = mime.type_().as_str() == "image";
        if !is_image {
            extension = Path::new(&filename)
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.to_ascii_lowercase())
                .or_else(|| {
                    mime_guess::get_mime_extensions(mime)
                        .and_then(|ext| ext.first().map(|ext| ext.to_string()))
                });
            debug!("extension: {:?}", &extension);
        }

        let (tmp_path, mut f) = create_unique_temp_file(&out_dir)?;
        debug!("tmp_filepath_internal: {:?}", tmp_path);
        tmp_guard = Some(TempFileGuard::new(tmp_path));

        let mut length = 0usize;
        let mut sha1_hasher = Sha1::new();
        let mut sha256_hasher = Sha256::new();
        let mut head_buf: Vec<u8> = Vec::with_capacity(16);

        while let Some(chunk_res) = field.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    save_result = Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Failed to read upload stream: {}", e),
                    ));
                    break;
                }
            };

            length += chunk.len();
            if length > max_size {
                save_result = Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "File size exceeds 20 MB limit",
                ));
                break;
            }

            if let Err(e) = f.write_all(&chunk) {
                save_result = Err(e);
                break;
            }
            sha1_hasher.update(&chunk);
            sha256_hasher.update(&chunk);

            if is_image && extension.is_none() {
                if head_buf.len() < 16 {
                    let need = (16 - head_buf.len()).min(chunk.len());
                    head_buf.extend_from_slice(&chunk[..need]);
                }
                if head_buf.len() >= 12 {
                    extension = Some(detect_allowed_image_extension(&head_buf)?.to_string());
                }
            }
        }

        if save_result.is_ok() {
            if is_image && extension.is_none() && length > 0 {
                extension = Some(detect_allowed_image_extension(&head_buf)?.to_string());
            }
            f.flush()?;
            f.sync_all()?;
            drop(f);
            streamed_hashes = Some((
                hex::encode(sha1_hasher.finalize()),
                hex::encode(sha256_hasher.finalize()),
            ));
            written_len = length;
        } else {
            drop(f);
        }
    }

    match save_result {
        Ok(_) => {
            if let Some(mut guard) = tmp_guard {
                let tmp_path = guard
                    .path()
                    .ok_or_else(|| ErrorBadRequest("No file uploaded"))?
                    .to_path_buf();

                if written_len == 0 {
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }

                let (expected_sha1, expected_sha256) = streamed_hashes
                    .as_ref()
                    .ok_or_else(|| ErrorBadRequest("Empty file not allowed"))?;

                if expected_sha1 == EMPTY_SHA1 || expected_sha256 == EMPTY_SHA256 {
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }

                // Ensure the closed & synced temp file on disk matches what was streamed
                let metadata = std::fs::metadata(&tmp_path)?;
                if metadata.len() == 0 {
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }
                if metadata.len() != written_len as u64 {
                    return Err(actix_web::error::InternalError::new(
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Uploaded file size mismatch on disk",
                        ),
                        actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                    )
                    .into());
                }

                let ext = extension.unwrap_or_else(|| "jpg".to_string());
                let (sha1_hash, sha256_hash) = move_by_hash(
                    &tmp_path,
                    &ext,
                    expected_sha1,
                    expected_sha256,
                    use_sha256_filename(),
                )?;
                guard.disarm();

                let mime_type = mime_type.map(|a| a.essence_str().to_owned());

                Ok(HttpResponse::Ok().json(json!({
                    "nonce": nonce,
                    "sha1": sha1_hash,
                    "sha256": sha256_hash,
                    "extension": ext,
                    "mime_type": mime_type.unwrap_or_else(|| "application/octet-stream".to_string()),
                    "dindex": dir_index
                })))
            } else {
                Err(ErrorBadRequest("No file uploaded").into())
            }
        }
        Err(e) => {
            if e.kind() == io::ErrorKind::InvalidData {
                Err(ErrorBadRequest(e.to_string()).into())
            } else {
                Err(actix_web::error::InternalError::new(
                    e,
                    actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                )
                .into())
            }
        }
    }
}

/// Verifies both on-disk SHA-1 and SHA-256 hashes against the streamed digests
/// (rejecting empty-input hashes) and renames `src_path` to `{primary_hash}.{extension}`.
fn move_by_hash(
    src_path: &Path,
    extension: &str,
    expected_sha1: &str,
    expected_sha256: &str,
    name_with_sha256: bool,
) -> Result<(String, String), io::Error> {
    if expected_sha1 == EMPTY_SHA1 || expected_sha256 == EMPTY_SHA256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Refusing to store file with empty-input hash",
        ));
    }

    let (disk_sha1, disk_sha256) = {
        let mut file = File::open(src_path)?;
        crypto::get_sha1_and_sha256_file(&mut file)?
    };

    if disk_sha1 == EMPTY_SHA1 || disk_sha256 == EMPTY_SHA256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Temporary file hashed to empty input on disk",
        ));
    }

    if disk_sha1 != expected_sha1 || disk_sha256 != expected_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Uploaded file hash mismatch: expected ({}, {}), got ({}, {})",
                expected_sha1, expected_sha256, disk_sha1, disk_sha256
            ),
        ));
    }

    let primary_hash = if name_with_sha256 {
        &disk_sha256
    } else {
        &disk_sha1
    };

    let mut new_path = src_path.to_path_buf();
    new_path.set_file_name(format!("{}.{}", primary_hash, extension));

    debug!("old_path: {:?}", src_path);
    debug!("new_path: {:?}", new_path);

    std::fs::rename(src_path, &new_path)?;

    Ok((disk_sha1, disk_sha256))
}

/// Zero-allocation body for HTTP HEAD responses that reports the real Content-Length
/// without streaming bytes over the wire.
struct HeadBody(u64);

impl actix_web::body::MessageBody for HeadBody {
    type Error = std::convert::Infallible;

    fn size(&self) -> actix_web::body::BodySize {
        actix_web::body::BodySize::Sized(self.0)
    }

    fn poll_next(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<actix_web::web::Bytes, Self::Error>>> {
        std::task::Poll::Ready(None)
    }
}

fn serve_static_file(
    req: &HttpRequest,
    filepath: &Path,
    default_mime: &str,
    inline_disposition: bool,
    not_found_msg: &'static str,
) -> HttpResponse {
    let metadata = match std::fs::metadata(filepath) {
        Ok(m) if m.is_file() => m,
        _ => {
            return HttpResponse::NotFound()
                .content_type("text/plain; charset=utf-8")
                .body(not_found_msg);
        }
    };

    let len = metadata.len();
    let mtime = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let mtime_dur = mtime.duration_since(UNIX_EPOCH).unwrap_or_default();
    let etag = format!(
        "\"{:x}-{:x}-{:x}\"",
        len,
        mtime_dur.as_secs(),
        mtime_dur.subsec_nanos()
    );
    let last_modified = httpdate::fmt_http_date(mtime);

    if let Some(inm) = req
        .headers()
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
    {
        if inm.trim() == etag {
            return HttpResponse::NotModified()
                .insert_header(("ETag", etag))
                .insert_header(("Last-Modified", last_modified))
                .insert_header(("Cache-Control", "max-age=14400"))
                .finish();
        }
    }

    let content_type = mime_guess::from_path(filepath)
        .first_raw()
        .unwrap_or(default_mime);

    let mut builder = HttpResponse::Ok();
    builder
        .content_type(content_type)
        .insert_header(("ETag", etag))
        .insert_header(("Last-Modified", last_modified))
        .insert_header(("Cache-Control", "max-age=14400"));

    if inline_disposition {
        builder.insert_header(("Content-Disposition", "inline"));
    }

    if *req.method() == Method::HEAD {
        builder.insert_header(("Content-Length", len.to_string()));
        return builder.body(HeadBody(len));
    }

    match std::fs::read(filepath) {
        Ok(bytes) => builder.body(bytes),
        Err(_) => HttpResponse::NotFound()
            .content_type("text/plain; charset=utf-8")
            .body(not_found_msg),
    }
}

/// Serves either a configured directory asset (`GET /docs/{file}`, `GET /ijazah/{file}`, ...)
/// or a Thumbor-signed image (`GET /{signature}/{size...}/{file}` from `OUT_DIR`).
async fn view_dir_or_image(req: HttpRequest, path: web::Path<(String, String)>) -> HttpResponse {
    let (first, tail) = path.into_inner();

    // 1. Directory asset lookup (e.g. /docs/<file> -> OUT_DIR_DOCS, /ijazah/<file> -> OUT_DIR_IJAZAH)
    if !first.is_empty()
        && first.len() <= 32
        && first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        if let Ok(dir_path) = env::var(format!("OUT_DIR_{}", first.to_uppercase())) {
            if !is_safe_filename(&tail) {
                return HttpResponse::BadRequest()
                    .content_type("text/plain; charset=utf-8")
                    .body("Invalid filename.");
            }
            let filepath = Path::new(&dir_path).join(&tail);
            debug!("view_file filepath: {:?}", filepath);
            return serve_static_file(
                &req,
                &filepath,
                "application/octet-stream",
                true,
                "File not found",
            );
        }
    }

    // 2. Thumbor signed image lookup (GET /{signature}/{ops}/{filename} or /{signature}/{filename})
    let thumbor_secret = match env::var("THUMBOR_SECRET_KEY")
        .or_else(|_| env::var("THUMBOR_SECURITY_KEY"))
    {
        Ok(k) if !k.is_empty() => k,
        _ => {
            return HttpResponse::InternalServerError()
                .content_type("text/plain; charset=utf-8")
                .body("THUMBOR_SECRET_KEY not set");
        }
    };

    debug!("url: {}", tail);
    debug!("signature: {}", first);

    if !crypto::verify_thumbor_signature(thumbor_secret.as_bytes(), &tail, &first) {
        return HttpResponse::BadRequest()
            .content_type("text/plain; charset=utf-8")
            .body("Invalid signature.");
    }

    if tail.split('/').any(|seg| seg == ".." || seg.contains('\\')) {
        return HttpResponse::BadRequest()
            .content_type("text/plain; charset=utf-8")
            .body("Invalid filename.");
    }

    let filename = tail.rsplit('/').next().unwrap_or("");
    if !is_safe_filename(filename) {
        return HttpResponse::BadRequest()
            .content_type("text/plain; charset=utf-8")
            .body("Invalid filename.");
    }

    let out_dir = match env::var("OUT_DIR") {
        Ok(d) => d,
        Err(_) => {
            return HttpResponse::InternalServerError()
                .content_type("text/plain; charset=utf-8")
                .body("OUT_DIR not set");
        }
    };

    let filepath = Path::new(&out_dir).join(filename);
    debug!("filepath: {:?}", filepath);
    serve_static_file(&req, &filepath, "image/jpeg", false, "Image not found")
}

async fn get_nonce() -> ApiResult {
    let a_nonce = nonce::nonce();
    Ok(HttpResponse::Ok().body(a_nonce.to_string()))
}

pub(crate) fn configure_routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/get_nonce", web::get().to(get_nonce))
        // `/image` kept active for Siskader & nu.id avatar/documentation uploads
        .route("/image", web::post().to(save_file))
        .route("/upload", web::post().to(save_file))
        .route(
            "/{first}/{tail:.*}",
            web::route()
                .guard(guard::Any(guard::Get()).or(guard::Head()))
                .to(view_dir_or_image),
        );
}

// Rate limiting middleware
#[derive(Clone)]
pub struct RateLimitMiddleware {
    rate_limiter: RateLimiter,
}

impl RateLimitMiddleware {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            rate_limiter: RateLimiter::new(max_requests, window),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimitMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type InitError = ();
    type Transform = RateLimitMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RateLimitMiddlewareService {
            service,
            rate_limiter: self.rate_limiter.clone(),
        }))
    }
}

pub struct RateLimitMiddlewareService<S> {
    service: S,
    rate_limiter: RateLimiter,
}

impl<S, B> Service<ServiceRequest> for RateLimitMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if let Err(e) = self.rate_limiter.check_rate_limit(&req) {
            let res = HttpResponse::TooManyRequests()
                .json(json!({ "error": e.to_string() }))
                .map_into_right_body();
            return Box::pin(ready(Ok(req.into_response(res))));
        }
        let fut = self.service.call(req);
        Box::pin(async move { Ok(fut.await?.map_into_left_body()) })
    }
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Sets the port to listen to.
    #[arg(short, long, default_value = "8008")]
    port: u16,

    /// Sets the host to listen to.
    #[arg(long, default_value = "127.0.0.1")]
    listen: String,
}

#[actix_web::main]
async fn main() -> Result<()> {
    dotenv().expect(".env not found.");
    env_logger::init();

    println!(
        "\nWelcome to Rantang version {}\n",
        env!("CARGO_PKG_VERSION")
    );

    let args = Args::parse();

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");

    // check if exists and create if not
    if !Path::new(&out_dir).exists() {
        std::fs::create_dir_all(&out_dir).expect("Failed to create OUT_DIR");
    }

    let mut out_dir_count = 0;
    for (key, value) in env::vars() {
        if key.starts_with("OUT_DIR_") {
            let dir = value;
            if !Path::new(&dir).exists() {
                std::fs::create_dir_all(&dir).expect(&format!("Failed to create {}", &dir));
            }
            out_dir_count += 1;
            debug!("out dir #{}: {}", out_dir_count, dir);
        }
    }
    debug!("total out dir: {}", out_dir_count);

    let cors_allow_all =
        env::var("CORS_ALLOW_ALL").ok().as_ref().map(|a| a.as_str()) == Some("true");

    let rate_limit_max: usize = env::var("RATE_LIMIT_MAX_REQUESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    let rate_limit_window: u64 = env::var("RATE_LIMIT_WINDOW_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);

    let bind = format!("{}:{}", args.listen, args.port);
    println!("Listening on {}", bind);

    let rate_limiter = RateLimitMiddleware::new(rate_limit_max, Duration::from_secs(rate_limit_window));

    if cors_allow_all {
        debug!("CORS_ALLOW_ALL is set to true. Allowing all origins.");
        HttpServer::new(move || {
            let cors = Cors::default()
                .allow_any_origin()
                .allow_any_header()
                .allow_any_method();
            App::new()
                .wrap(rate_limiter.clone())
                .wrap(cors)
                .wrap(middleware::Logger::default())
                .configure(configure_routes)
        })
        .bind(bind)?
        .run()
        .await?;
    } else {
        HttpServer::new(move || {
            App::new()
                .wrap(rate_limiter.clone())
                .wrap(middleware::Logger::default())
                .configure(configure_routes)
        })
        .bind(bind)?
        .run()
        .await?;
    }

    Ok(())
}
