use actix_web::error::ErrorTooManyRequests;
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

    pub fn check_rate_limit(&self, req: &ServiceRequest) -> Result<(), Error> {
        let ip = req
            .peer_addr()
            .and_then(|addr| Some(addr.ip()))
            .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)));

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

