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
///
use actix_cors::Cors;
use actix_error::ErrorBadRequest;
use actix_multipart::Multipart;
use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error as actix_error, middleware, web, App, HttpRequest, HttpResponse, HttpServer,
};
use anyhow::Result;
use clap::Parser;
use dotenvy::dotenv;
use error::{to_str_err, ApiResult, MyError};
use futures::{StreamExt, TryStreamExt, future::Either};
use image::ImageFormat;
use log::debug;
use serde_json::json;
use std::fs::File;
use std::io::Write;
use std::future::{ready, Ready};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{env, io};

use crate::error::img_error;
use crate::rate_limiter::RateLimiter;

mod error;
#[cfg(test)]
mod tests;

mod crypto;
mod nonce;
mod rate_limiter;
#[cfg(test)]
mod security_tests;

/// Gets the header value from an [`HttpRequest`](HttpRequest) object.
///
/// # Arguments
///
/// * `key` - A string slice with the name of the header.
/// * `req` - An [`HttpRequest`](HttpRequest) reference.
///
/// # Errors
///
/// If the `key` is not present in the `req`'s headers, or if the value of the
/// header
/// is an empty string, an [`ErrorBadRequest`](ErrorBadRequest) is returned.
///
/// # Examples
///
/// ```
/// let req = HttpRequest::new(Method::GET, "localhost".parse().unwrap(),
/// false);
/// let res = get_header_value("key", &req);
/// assert!(res.is_err());
/// ```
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

/// Verifies a signature against a range of nonces using a secret key.
///
/// # Arguments
///
/// * `secret_key` - A string slice that holds the secret key.
/// * `nonce` - A slice of 64 bit unsigned integers.
/// * `signature` - A string slice that holds the signature to verify.
///
/// # Examples
///
/// ```
/// let secret_key = "mysecretkey";
/// let nonce = [1, 2, 3];
/// let signature = "signhere";
/// assert!(verify_signature_nonce_range(secret_key, nonce, signature));
/// ```
fn verify_signature_nonce_range(secret_key: &str, nonce: &[u64], signature: &str) -> bool {
    let mut result = false;
    for n in nonce {
        if crypto::verify_signature(
            secret_key.as_bytes(),
            (*n).to_string().as_bytes(),
            signature,
        ) {
            result = true;
            break;
        }
    }
    result
}

async fn save_file(req: HttpRequest, mut payload: Multipart) -> ApiResult {
    let mut save_result: Result<(), io::Error> = Ok(());
    let max_size = 20 * 1024 * 1024; // 20mb
    
    // Define allowed MIME types
    let allowed_mime_types = vec![
        "image/jpeg",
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

    let calculated_signature =
        crypto::sign_message(secret_key.as_bytes(), &nonce.to_string().as_bytes());
    debug!("[server] signature: {}", calculated_signature);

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
        if !dir_index.chars().all(|c| c.is_alphanumeric() || c == '_') 
            || dir_index.is_empty() 
            || dir_index.len() > 32 {
            return Err(ErrorBadRequest("Invalid directory index.").into());
        }
        
        out_dir = env::var(format!("OUT_DIR_{}", dir_index))
            .map_err(|_| ErrorBadRequest(format!("Unknown dir index: {}", dir_index)))?;
        
        // Validate the resolved directory path
        let out_dir_path = std::path::Path::new(&out_dir);
        if !out_dir_path.exists() || !out_dir_path.is_dir() {
            return Err(ErrorBadRequest("Invalid output directory.").into());
        }
        
        Some(dir_index)
    } else {
        None
    };

    let mut tmp_filepath: Option<String> = None;
    let mut extension: Option<String> = None;
    let mut mime_type: Option<mime_guess::Mime> = None;

    if let Ok(Some(mut field)) = payload.try_next().await {
        debug!("field: {:?}", &field);
        let content = field.content_disposition();
        let filename = content
            .get_filename()
            .ok_or_else(|| ErrorBadRequest("No filename in content disposition"))?;

        debug!("filename: {}", filename);

        // Validate filename to prevent path traversal attacks
        if filename.contains('/') 
            || filename.contains('\\')
            || filename.contains("..")
            || filename.starts_with('.')
            || filename.contains('\0')
            || filename.contains('%')
            || filename.is_empty()
            || filename.len() > 255 {
            return Err(ErrorBadRequest("Invalid filename.").into());
        }

        let filename = filename.to_owned();

        if filename == "blob" {
            // get from header Content-type
            let content_type = field.content_type().map(|m| m.essence_str()).unwrap_or_else(|| "image/jpg");
            debug!("content_type: {}", content_type);
            debug!("content_type.essence_str(): {}", content_type);
            mime_type = content_type.parse().ok();
        }else{
            mime_type = Some(mime_guess::from_path(&filename).first_or_octet_stream());
        }

        debug!("mime_type: {:?}", mime_type);
        
        // Validate MIME type
        if let Some(ref mime) = mime_type {
            let mime_str = mime.essence_str();
            if !allowed_mime_types.contains(&mime_str) {
                return Err(ErrorBadRequest(format!("File type '{}' is not allowed", mime_str)).into());
            }
        }

        let a_nonce = nonce::nonce();
        let tmp_filepath_internal = format!("{}/tmp-{}-{}", out_dir, a_nonce, &filename);
        debug!("tmp_filepath_internal: {}", tmp_filepath_internal);

        let mut f = File::create(&tmp_filepath_internal)?;

        tmp_filepath = Some(tmp_filepath_internal);

        let mut length = 0usize;

        // let mut determined_format = false;

        while let Some(chunk) = field.next().await {
            let chunk = chunk.unwrap();
            let file_head = &chunk[0..10];
            length += chunk.len();
            if length > max_size {
                save_result = Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "File size exceeds 20 MB limit",
                ));
                break;
            }
            f.write_all(&chunk).unwrap();
            if mime_type.as_ref().map(|a| a.type_().as_str()) == Some("image") {
                if extension.is_none() {
                    let format = Some(image::guess_format(file_head).map_err(img_error)?);
                    match format {
                        Some(ImageFormat::Png) => {
                            extension = Some("png".to_string());
                        }
                        Some(ImageFormat::Jpeg) => {
                            extension = Some("jpg".to_string());
                        }
                        Some(ImageFormat::Gif) => {
                            extension = Some("gif".to_string());
                        }
                        Some(ImageFormat::WebP) => {
                            extension = Some("webp".to_string());
                        }
                        _ => {
                            save_result = Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Invalid image format. Must be JPEG, PNG, GIF, or WebP.",
                            ));
                            break;
                        }
                    }
                }
            } else {
                // get extension from the filename
                let mime_type = mime_type.as_ref().expect("mime_type is None");
                extension = Path::new(&filename)
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| ext.to_string())
                    .or_else(|| {
                        mime_guess::get_mime_extensions(&mime_type)
                            .and_then(|ext| ext.first().map(|ext| ext.to_string()))
                    });

                debug!("extension: {:?}", &extension);

                break;
            }
        }
    }
    match save_result {
        Ok(_) => {
            // calculate hash and rename it accordingly
            if let Some(tmp_filepath) = tmp_filepath {
                // Additional validation: ensure file was written and is not empty
                let metadata = std::fs::metadata(&tmp_filepath)?;
                if metadata.len() == 0 {
                    std::fs::remove_file(&tmp_filepath).ok();
                    return Err(ErrorBadRequest("Empty file not allowed").into());
                }
                
                let hash = move_by_hash(&tmp_filepath)?;

                let mime_type = mime_type.map(|a| a.essence_str().to_owned());

                Ok(HttpResponse::Ok().json(json!({
                    "nonce": nonce,
                    "sha256": hash,
                    "extension": extension.unwrap_or("jpg".to_string()),
                    "mime_type": mime_type.unwrap_or("application/octet-stream".to_string()),
                    "dindex": dir_index
                })))
            } else {
                Err(actix_error::ErrorBadRequest("No file uploaded").into())
            }
        }
        Err(e) => Err(actix_web::error::InternalError::new(
            e,
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
        ))?,
    }
}

/// Moves the given file, renaming it with its SHA256 hash as a file name.
///
/// # Arguments
///
/// * `src_path` - A string slice that holds the path to the file.
///
/// # Returns
///
/// A `Result` containing a `String` with the file's SHA1 hash.
///
/// # Examples
///
/// ```
/// let hash = move_by_hash("my_image.jpg").unwrap();
/// ```
fn move_by_hash(src_path: &str) -> Result<String, io::Error> {
    let mut path = PathBuf::from(src_path);

    let extension = Path::new(src_path)
        .extension()
        .and_then(|a| a.to_str())
        .unwrap_or_else(|| "jpg");

    let mut file = File::open(src_path)?;
    let hash = crypto::get_sha256_file(&mut file)?;

    path.set_file_name(format!("{}.{}", hash, extension));

    let new_path = path.to_str().unwrap().to_string();

    debug!("old_path: {}", src_path);
    debug!("new_path: {}", new_path);

    std::fs::rename(src_path, new_path.clone())?;

    Ok(hash)
}

async fn get_nonce() -> ApiResult {
    let a_nonce = nonce::nonce();
    Ok(HttpResponse::Ok().body(a_nonce.to_string()))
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
    type Response = ServiceResponse<B>;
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
    type Response = ServiceResponse<B>;
    type Error = actix_web::Error;
    type Future = Either<S::Future, Ready<Result<ServiceResponse<B>, actix_web::Error>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if let Err(e) = self.rate_limiter.check_rate_limit(&req) {
            return Either::Right(ready(Err(e)));
        }
        Either::Left(self.service.call(req))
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
            // check if exists and create if not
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

    let bind = format!("{}:{}", args.listen, args.port);
    println!("Listening on {}", bind);

    // Configure rate limiting: 10 requests per minute per IP
    let rate_limiter = RateLimitMiddleware::new(10, Duration::from_secs(60));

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
                .route("/get_nonce", web::get().to(get_nonce))
                // @deprecated: `/image` is deprecated, use `/upload` instead
                .route("/image", web::post().to(save_file))
                .route("/upload", web::post().to(save_file))
        })
        .bind(bind)?
        .run()
        .await?;
    } else {
        HttpServer::new(move || {
            App::new()
                .wrap(rate_limiter.clone())
                .wrap(middleware::Logger::default())
                .route("/get_nonce", web::get().to(get_nonce))
                // @deprecated: `/image` is deprecated, use `/upload` instead
                .route("/image", web::post().to(save_file))
                .route("/upload", web::post().to(save_file))
        })
        .bind(bind)?
        .run()
        .await?;
    }

    Ok(())
}
