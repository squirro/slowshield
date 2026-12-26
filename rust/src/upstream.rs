//! Requests to the registries. Mirrors src/slowshield/upstream.py.
//!
//! Redirects are followed only to configured hosts, so this can't become an open proxy, and without credentials once
//! the origin changes. Documents go to disk as they arrive; reading one back into memory takes a share of a fixed
//! budget, so a burst of large documents queues instead of filling memory.

use std::collections::HashSet;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{self, HeaderMap};
use reqwest::{Client, ClientBuilder, StatusCode, Url};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::VERSION;
use crate::documents::{Blob, Documents, Spool};

const HOPS: usize = 4;
const ATTEMPTS: u32 = 2;
const METADATA_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamError {
    Failed(String),
    TooLarge,
    /// No memory for it within a reasonable wait.
    Overloaded,
}

impl UpstreamError {
    fn new(detail: impl Into<String>) -> Self {
        UpstreamError::Failed(detail.into())
    }

    pub fn detail(&self) -> &str {
        match self {
            UpstreamError::Failed(d) => d,
            UpstreamError::TooLarge => "upstream document too large",
            UpstreamError::Overloaded => "too many large documents at once",
        }
    }
}

impl From<reqwest::Error> for UpstreamError {
    /// Said without the URL, which goes to the client.
    fn from(e: reqwest::Error) -> Self {
        UpstreamError::new(if e.is_timeout() {
            "the upstream registry timed out"
        } else if e.is_connect() {
            "cannot connect to the upstream registry"
        } else {
            "the upstream response could not be read"
        })
    }
}

impl From<std::io::Error> for UpstreamError {
    fn from(e: std::io::Error) -> Self {
        UpstreamError::new(format!("local storage: {e}"))
    }
}

pub struct Fetched {
    pub status: StatusCode,
    pub etag: Option<String>,
    pub content_type: String,
    pub url: String, // after redirects
    pub body: Spool,
}

pub struct Upstream {
    documents: Client,
    artifacts: Client,
    allowed: HashSet<String>,
}

fn client(b: ClientBuilder) -> Result<Client, String> {
    b.user_agent(format!("slowshield/{VERSION} (+https://github.com/squirro/slowshield)"))
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(32)
        .build()
        .map_err(|e| e.to_string())
}

pub fn header_text(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    Some(headers.get(name)?.to_str().ok()?.to_owned())
}

impl Upstream {
    pub fn new<'a>(urls: impl Iterator<Item = &'a String>) -> Result<Self, String> {
        let mut allowed = HashSet::new();
        for url in urls {
            let host = Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_lowercase));
            allowed.insert(host.ok_or_else(|| format!("not a URL with a host: '{url}'"))?);
        }
        Ok(Upstream {
            documents: client(Client::builder())?,
            // Not decompressed: the digests are over the bytes the registry serves. HTTP/1.1, because over HTTP/2 a few
            // slow clients would use up the connection's window and stall every other download.
            artifacts: client(Client::builder().http1_only().no_gzip().no_zstd().no_deflate())?,
            allowed,
        })
    }

    fn check(&self, url: &Url) -> Result<(), UpstreamError> {
        if url.host_str().is_some_and(|h| self.allowed.contains(&h.to_lowercase())) {
            Ok(())
        } else {
            Err(UpstreamError::new("redirect to a host that is not a configured upstream"))
        }
    }

    /// GET with redirects, up to the response headers.
    async fn send(
        &self,
        client: &Client,
        url: &str,
        mut headers: HeaderMap,
        timeout: Option<Duration>,
    ) -> Result<reqwest::Response, UpstreamError> {
        let mut url = Url::parse(url).map_err(|_| UpstreamError::new("invalid upstream URL"))?;
        for _ in 0..HOPS {
            self.check(&url)?;
            let mut req = client.get(url.clone()).headers(headers.clone());
            if let Some(t) = timeout {
                req = req.timeout(t);
            }
            let resp = req.send().await?;
            let location = header_text(resp.headers(), header::LOCATION)
                .filter(|_| matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308));
            let Some(location) = location else { return Ok(resp) };
            let target = url.join(&location).map_err(|_| UpstreamError::new("invalid redirect"))?;
            if target.origin() != url.origin() {
                headers.remove(header::AUTHORIZATION);
                headers.remove(header::COOKIE);
            }
            url = target;
        }
        Err(UpstreamError::new("too many redirects"))
    }

    /// A document from the first mirror that answers. Any status below 500 except 429 is an answer.
    pub async fn fetch(
        &self,
        urls: &[String],
        headers: HeaderMap,
        max_bytes: u64,
        store: &Documents,
    ) -> Result<Fetched, UpstreamError> {
        let mut last = UpstreamError::new("no upstream configured");
        for url in urls {
            for attempt in 0..ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(200) * attempt).await;
                }
                match self.fetch_once(url, headers.clone(), max_bytes, store).await {
                    Ok(f) if f.status.as_u16() < 500 && f.status != StatusCode::TOO_MANY_REQUESTS => return Ok(f),
                    Ok(f) => last = UpstreamError::new(format!("upstream returned {}", f.status.as_u16())),
                    Err(UpstreamError::TooLarge) => return Err(UpstreamError::TooLarge),
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    async fn fetch_once(
        &self,
        url: &str,
        headers: HeaderMap,
        max_bytes: u64,
        store: &Documents,
    ) -> Result<Fetched, UpstreamError> {
        let mut resp = self.send(&self.documents, url, headers, Some(METADATA_TIMEOUT)).await?;
        // reqwest drops the header for the codings it undoes. One it didn't ask for would reach the parser as noise.
        if let Some(coding) = header_text(resp.headers(), header::CONTENT_ENCODING)
            && !coding.trim().eq_ignore_ascii_case("identity")
        {
            return Err(UpstreamError::new(format!("unrequested Content-Encoding: {coding}")));
        }
        let mut body = store.spool();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() as u64 > max_bytes {
                return Err(UpstreamError::TooLarge);
            }
            body.write_all(&chunk)?;
        }
        Ok(Fetched {
            status: resp.status(),
            etag: header_text(resp.headers(), header::ETAG),
            content_type: header_text(resp.headers(), header::CONTENT_TYPE).unwrap_or_default(),
            url: resp.url().to_string(),
            body,
        })
    }

    /// An artifact, body unread. The caller checks the status.
    pub async fn stream(&self, url: &str) -> Result<reqwest::Response, UpstreamError> {
        self.send(&self.artifacts, url, HeaderMap::new(), None).await
    }
}

/// Memory for documents being parsed, shared by all requests.
pub struct Budget {
    permits: Arc<Semaphore>,
    total: u32, // KiB
}

impl Budget {
    pub fn new(bytes: u64) -> Self {
        let total = u32::try_from(bytes >> 10).unwrap_or(u32::MAX);
        Budget { permits: Arc::new(Semaphore::new(total as usize)), total }
    }

    /// Room to parse a document: about twice its size, for the text and what is made of it. Waits for others to
    /// finish; one larger than the whole budget gets all of it.
    pub async fn take(&self, document: &Blob) -> Result<OwnedSemaphorePermit, UpstreamError> {
        let want = u32::try_from((document.len() * 2) >> 10).unwrap_or(u32::MAX).clamp(1, self.total);
        match tokio::time::timeout(Duration::from_secs(20), self.permits.clone().acquire_many_owned(want)).await {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(UpstreamError::Overloaded),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_configured_hosts() {
        let up = Upstream::new([&"https://pypi.org".to_owned()].into_iter()).unwrap();
        assert!(up.check(&Url::parse("https://PyPI.org/simple/").unwrap()).is_ok());
        assert!(up.check(&Url::parse("https://pypi.org.evil.example/").unwrap()).is_err());
        assert!(up.check(&Url::parse("https://pypi.org@evil.example/").unwrap()).is_err());
        assert!(Upstream::new([&"nonsense".to_owned()].into_iter()).is_err());
    }

    #[tokio::test]
    async fn the_budget_admits_one_oversized_document() {
        let b = Budget::new(1 << 20);
        let big = b.take(&Blob::Memory(vec![0; 3 << 20].into())).await.unwrap();
        assert_eq!(b.permits.available_permits(), 0);
        drop(big);
        assert_eq!(b.permits.available_permits(), 1024);
    }
}
