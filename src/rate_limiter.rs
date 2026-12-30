use actix_web::error::ErrorTooManyRequests;
use actix_web::http::Method;
use actix_web::{dev::ServiceRequest, Error};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct RateLimiter {
    requests: Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>,
    max_requests: usize,
    window: Duration,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            requests: Arc::new(Mutex::new(HashMap::new())),
            max_requests,
            window,
        }
    }

    fn extract_client_ip(req: &ServiceRequest) -> IpAddr {
        for header_name in ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"] {
            if let Some(val) = req.headers().get(header_name).and_then(|v| v.to_str().ok()) {
                if let Some(first) = val.split(',').next().map(str::trim) {
                    if let Ok(ip) = first.parse::<IpAddr>() {
                        return ip;
                    }
                }
            }
        }

        req.peer_addr()
            .map(|addr| addr.ip())
            .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)))
    }

    pub fn check_rate_limit(&self, req: &ServiceRequest) -> Result<(), Error> {
        // Disabled when max_requests == 0, and never throttle CORS preflight or read-only GET/HEAD asset fetches.
        if self.max_requests == 0
            || matches!(
                *req.method(),
                Method::OPTIONS | Method::GET | Method::HEAD
            )
        {
            return Ok(());
        }

        let ip = Self::extract_client_ip(req);
        let now = Instant::now();
        let mut requests = self.requests.lock().unwrap();

        let timestamps = requests.entry(ip).or_insert_with(Vec::new);

        // Remove old timestamps outside the window
        timestamps.retain(|&timestamp| now.duration_since(timestamp) < self.window);

        if timestamps.len() >= self.max_requests {
            return Err(ErrorTooManyRequests("Rate limit exceeded"));
        }

        timestamps.push(now);
        Ok(())
    }
}

