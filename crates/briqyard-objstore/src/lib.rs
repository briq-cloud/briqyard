//! Where backups go, the machines' and the fleet's registry's: an S3 bucket (any provider that
//! speaks the API: Scaleway, OVH, Hetzner, AWS, MinIO) or a directory, for development and for a
//! host that backs up to its own second disk. Both are Apache Arrow's `object_store` (ADR 0034):
//! its S3 client (SigV4, multipart upload, retries with backoff, a get that resumes) and its
//! local file system, behind one small API. Streams in and out, so a disk of any size passes
//! without landing on the host's disk or in its memory.

use anyhow::{anyhow, Context, Result};
use futures::{Stream, StreamExt, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::buffered::BufWriter;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse,
    HttpResponseBody, HttpService,
};
use object_store::local::LocalFileSystem;
use object_store::path::Path;
use object_store::prefix::PrefixStore;
use object_store::{ClientOptions, ObjectStoreExt, PutMode, PutOptions, RetryConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

/// The smallest part of a multipart upload. A stream shorter than its part is a single PUT.
const PART: usize = 32 << 20;
const PART_MAX: u64 = 128 << 20;
const TARGET_PARTS: u64 = 800;
const MAX_PARTS: u64 = 1_000;
const MAX_STREAM: u64 = MAX_PARTS * PART_MAX;
const UPLOADS: usize = 4;
const BUFFERED: usize = 256 << 20;
const STREAMS: usize = 2;

/// The part size and the parts in flight for a stream expected to hold `bytes`.
fn parts_for(bytes: u64) -> (usize, usize) {
    let part = bytes
        .div_ceil(TARGET_PARTS)
        .next_multiple_of(1 << 20)
        .clamp(PART as u64, PART_MAX) as usize;
    (part, (BUFFERED / part).saturating_sub(1).clamp(1, UPLOADS))
}
/// A request is given this long to send its body and get its answer's head, then this long
/// between two pieces of its answer: a stalled connection fails, a long download does not.
const STALL: Duration = Duration::from_secs(300);
/// What a failed request gets: tried again with backoff (100 ms doubling to 15 s) up to 10
/// times, within 10 minutes of its first try. A get cut mid-stream resumes where it was.
fn retry() -> RetryConfig {
    RetryConfig {
        max_retries: 10,
        retry_timeout: Duration::from_secs(600),
        ..Default::default()
    }
}

#[derive(Clone)]
pub struct ObjectStore {
    inner: Arc<dyn object_store::ObjectStore>,
    uploads: Arc<Semaphore>,
    /// `s3` or `file`, for errors.
    scheme: &'static str,
    url: String,
}

// Use the same SDK constructor for small PUTs and multipart completion.
fn local_filesystem(path: &str) -> Result<LocalFileSystem> {
    Ok(LocalFileSystem::new_with_prefix(path)
        .with_context(|| format!("backup store {path}"))?
        .with_automatic_cleanup(true)
        .with_fsync(true))
}

/// A bounded listing observation, not a snapshot or proof of object contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedObject {
    pub key: String,
    pub bytes: u64,
    identity: String,
    version: Option<String>,
}

/// Exhaustion is explicit: reaching a limit must never look like an empty remainder.
pub struct BoundedList {
    pub objects: Vec<ListedObject>,
    pub complete: bool,
}

impl ListedObject {
    fn of(meta: &object_store::ObjectMeta) -> Result<Self> {
        let key = meta.location.to_string();
        // Bound retained path and provider identity data as well as object count.
        anyhow::ensure!(key.len() <= 1024, "listing key exceeds census limit");
        anyhow::ensure!(
            meta.e_tag.as_ref().is_none_or(|s| s.len() <= 1024)
                && meta.version.as_ref().is_none_or(|s| s.len() <= 1024),
            "listing identity exceeds census limit"
        );
        Ok(Self {
            key,
            bytes: meta.size,
            identity: format!("{:?}/{}", meta.e_tag, meta.last_modified),
            version: meta.version.clone(),
        })
    }

    fn matches(&self, meta: &object_store::ObjectMeta) -> Result<bool> {
        let current = Self::of(meta)?;
        // LIST may omit a version that GET supplies. A version observed by LIST must match.
        Ok(self.key == current.key
            && self.bytes == current.bytes
            && self.identity == current.identity
            && self
                .version
                .as_ref()
                .is_none_or(|version| current.version.as_ref() == Some(version)))
    }
}

pub type Reader = Box<dyn AsyncRead + Unpin + Send>;

impl ObjectStore {
    /// `file:///var/lib/briqyard/backups` or `s3://bucket/prefix`; the S3 form needs the
    /// endpoint, the region and the credentials.
    pub fn open(
        store: &str,
        endpoint: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
    ) -> Result<Self> {
        Self::open_with(store, endpoint, region, access_key, secret_key, retry())
    }

    fn open_with(
        store: &str,
        endpoint: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
        retry: RetryConfig,
    ) -> Result<Self> {
        if let Some(path) = store.strip_prefix("file://") {
            if path.is_empty() {
                return Err(anyhow!("backup.store: file:// needs a path"));
            }
            std::fs::create_dir_all(path).with_context(|| format!("backup store {path}"))?;
            let fs = local_filesystem(path)?;
            return Ok(Self {
                inner: Arc::new(fs),
                uploads: Arc::new(Semaphore::new(STREAMS)),
                scheme: "file",
                url: format!("file://{path}"),
            });
        }
        if let Some(rest) = store.strip_prefix("s3://") {
            let (name, prefix) = rest.split_once('/').unwrap_or((rest, ""));
            if name.is_empty() {
                return Err(anyhow!("backup.store: s3:// needs a bucket"));
            }
            if endpoint.is_empty() {
                return Err(anyhow!("backup.endpoint is required for an s3:// store"));
            }
            if access_key.is_empty() || secret_key.is_empty() {
                return Err(anyhow!(
                    "BRIQYARD_S3_ACCESS_KEY and BRIQYARD_S3_SECRET_KEY are required for an s3:// store"
                ));
            }
            let region = if region.is_empty() {
                "us-east-1"
            } else {
                region
            };
            let s3 = AmazonS3Builder::new()
                .with_endpoint(endpoint)
                .with_allow_http(endpoint.starts_with("http://"))
                .with_bucket_name(name)
                .with_region(region)
                .with_access_key_id(access_key)
                .with_secret_access_key(secret_key)
                .with_retry(retry)
                .with_http_connector(Connector)
                .build()
                .map_err(|e| anyhow!("backup bucket: {e}"))?;
            let prefix = prefix.trim_matches('/');
            let inner: Arc<dyn object_store::ObjectStore> = if prefix.is_empty() {
                Arc::new(s3)
            } else {
                let p = Path::parse(prefix).map_err(|e| anyhow!("backup.store prefix: {e}"))?;
                Arc::new(PrefixStore::new(s3, p))
            };
            return Ok(Self {
                inner,
                uploads: Arc::new(Semaphore::new(STREAMS)),
                scheme: "s3",
                url: format!("s3://{name}/{prefix}"),
            });
        }
        Err(anyhow!(
            "backup.store {store:?}: want file:///path or s3://bucket/prefix"
        ))
    }

    pub fn describe(&self) -> String {
        self.url.clone()
    }

    /// A key as a path: `/`-separated, no empty part, no `..`, so a key never leaves the store.
    fn path(key: &str) -> Result<Path> {
        if key.split('/').any(|p| p == ".." || p.is_empty()) {
            return Err(anyhow!("bad object key {key:?}"));
        }
        Path::parse(key).map_err(|e| anyhow!("bad object key {key:?}: {e}"))
    }

    fn failed(&self, op: &str, key: &str, e: impl std::fmt::Display) -> anyhow::Error {
        anyhow!("{} {op} {key}: {e}", self.scheme)
    }

    /// Writes an object from a stream; returns how many bytes it holds. A stream that fails
    /// midway leaves nothing: its upload is aborted.
    pub async fn put(&self, key: &str, reader: impl AsyncRead + Unpin + Send) -> Result<u64> {
        self.put_sized(key, reader, 0).await
    }

    pub fn check_upload_size(&self, bytes: u64) -> Result<()> {
        anyhow::ensure!(
            self.scheme != "s3" || bytes <= MAX_STREAM,
            "estimated stream of {bytes} bytes exceeds the S3 upload limit of {MAX_STREAM} bytes (125 GiB)"
        );
        Ok(())
    }

    /// `put` of a stream expected to hold about `bytes`, which sets its parts.
    pub async fn put_sized(
        &self,
        key: &str,
        reader: impl AsyncRead + Unpin + Send,
        bytes: u64,
    ) -> Result<u64> {
        self.check_upload_size(bytes)?;
        let _slot = self.uploads.acquire().await?;
        let (part, uploads) = parts_for(if self.scheme == "s3" { bytes } else { 0 });
        let mut w = BufWriter::with_capacity(self.inner.clone(), Self::path(key)?, part)
            .with_max_concurrency(uploads);
        let mut reader = tokio::io::BufReader::with_capacity(1 << 20, reader);
        let n = match tokio::io::copy_buf(&mut reader, &mut w).await {
            Ok(n) => n,
            Err(e) => {
                if let Err(err) = w.abort().await {
                    let err = self.failed("abort", key, err);
                    tracing::warn!(key, err = %err, "upload left in the store");
                }
                return Err(self.failed("put", key, e));
            }
        };
        w.shutdown().await.map_err(|e| self.failed("put", key, e))?;
        Ok(n)
    }

    /// Reads an object as a stream.
    pub async fn get(&self, key: &str) -> Result<Reader> {
        let got = self
            .inner
            .get(&Self::path(key)?)
            .await
            .map_err(|e| self.failed("get", key, e))?;
        Ok(self.reader(got, key))
    }

    fn reader(&self, got: object_store::GetResult, key: &str) -> Reader {
        let (scheme, key) = (self.scheme, key.to_string());
        let stream = got
            .into_stream()
            .map_err(move |e| std::io::Error::other(format!("{scheme} get {key}: {e}")));
        Box::new(tokio_util::io::StreamReader::new(stream))
    }

    pub async fn put_bytes(&self, key: &str, data: &[u8]) -> Result<()> {
        self.put(key, data).await?;
        Ok(())
    }

    pub async fn create_verified_bytes(&self, key: &str, data: &[u8]) -> Result<()> {
        anyhow::ensure!(
            (1..=65536).contains(&data.len()),
            "invalid immutable object length"
        );
        self.create_bytes_if_absent(key, bytes::Bytes::copy_from_slice(data))
            .await?;
        let got = self
            .inner
            .get(&Self::path(key)?)
            .await
            .map_err(|e| self.failed("get", key, e))?;
        anyhow::ensure!(
            got.meta.size == data.len() as u64,
            "immutable object differs"
        );
        let stored = read_bounded(self.reader(got, key), data.len() as u64, data.len()).await?;
        anyhow::ensure!(stored == data, "immutable object differs");
        Ok(())
    }

    pub async fn create_bytes_if_absent(&self, key: &str, data: bytes::Bytes) -> Result<()> {
        anyhow::ensure!(!data.is_empty(), "invalid immutable object length");
        let path = Self::path(key)?;
        match self
            .inner
            .put_opts(
                &path,
                data.into(),
                PutOptions {
                    mode: PutMode::Create,
                    ..Default::default()
                },
            )
            .await
        {
            Ok(_) | Err(object_store::Error::AlreadyExists { .. }) => Ok(()),
            Err(e) => Err(self.failed("create", key, e)),
        }
    }

    pub async fn get_bytes(&self, key: &str) -> Result<Vec<u8>> {
        let r = self.get(key).await?;
        read_all(r).await
    }

    pub async fn get_small_bytes(&self, key: &str, limit: usize) -> Result<Vec<u8>> {
        anyhow::ensure!((1..=65536).contains(&limit), "invalid small object limit");
        let got = self
            .inner
            .get(&Self::path(key)?)
            .await
            .map_err(|e| self.failed("get", key, e))?;
        let size = got.meta.size;
        anyhow::ensure!(size <= limit as u64, "object exceeds the read limit");
        read_bounded(self.reader(got, key), size, limit).await
    }

    /// `get_bytes`, an object that is not there `None`: one deleted since it was listed.
    pub async fn get_bytes_if_present(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match self.inner.get(&Self::path(key)?).await {
            Ok(got) => Ok(Some(read_all(self.reader(got, key)).await?)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(self.failed("get", key, e)),
        }
    }

    pub async fn get_bytes_if_present_bounded(
        &self,
        key: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        match self.inner.get(&Self::path(key)?).await {
            Ok(got) => {
                let size = got.meta.size;
                Ok(Some(
                    read_bounded(self.reader(got, key), size, limit).await?,
                ))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(self.failed("get", key, e)),
        }
    }

    /// Keys under a prefix, sorted. A prefix is whole path segments: `m_1` is not `m_10`.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let p = Self::path(prefix.trim_end_matches('/'))?;
        let mut out: Vec<String> = self
            .inner
            .list(Some(&p))
            .map_ok(|m| m.location.to_string())
            .try_collect()
            .await
            .map_err(|e| self.failed("list", prefix, e))?;
        out.sort();
        Ok(out)
    }

    /// Streams only a nonempty prefix, retaining at most `limit` observations. An extra
    /// item is inspected to distinguish exact exhaustion from truncation. Backend page
    /// buffering is owned by the SDK; callers must also impose a deadline.
    pub async fn list_bounded(&self, prefix: &str, limit: usize) -> Result<BoundedList> {
        anyhow::ensure!((1..=4096).contains(&limit), "invalid census object limit");
        let mut stream = self.list_checked(prefix)?;
        let mut objects = Vec::new();
        while let Some(meta) = stream.next().await {
            let meta = meta?;
            if objects.len() == limit {
                return Ok(BoundedList {
                    objects,
                    complete: false,
                });
            }
            objects.push(meta);
        }
        Ok(BoundedList {
            objects,
            complete: true,
        })
    }

    pub fn list_checked<'a>(
        &'a self,
        prefix: &'a str,
    ) -> Result<impl Stream<Item = Result<ListedObject>> + 'a> {
        let path = Self::path(prefix.trim_end_matches('/'))?;
        Ok(self.inner.list(Some(&path)).map(move |meta| {
            let meta = meta.map_err(|e| self.failed("list", prefix, e))?;
            ListedObject::of(&meta)
        }))
    }

    /// Strict bounded metadata read. Missing, oversized or changed-since-list objects fail;
    /// no caller may interpret those cases as an absent reference or a valid empty record.
    /// The provider identity check detects some races, not an atomic inventory.
    pub async fn get_bytes_bounded(&self, listed: &ListedObject, limit: usize) -> Result<Vec<u8>> {
        anyhow::ensure!(
            (1..=65536).contains(&limit),
            "invalid census metadata limit"
        );
        anyhow::ensure!(listed.bytes <= limit as u64, "census metadata too large");
        let got = self
            .inner
            .get(&Self::path(&listed.key)?)
            .await
            .map_err(|e| self.failed("get", &listed.key, e))?;
        anyhow::ensure!(listed.matches(&got.meta)?, "census metadata changed");
        read_bounded(self.reader(got, &listed.key), listed.bytes, limit).await
    }

    /// Removes an object; missing is success. For the pruning of old backups.
    pub async fn delete(&self, key: &str) -> Result<()> {
        match self.inner.delete(&Self::path(key)?).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(self.failed("delete", key, e)),
        }
    }
}

async fn read_bounded(reader: Reader, expected: u64, limit: usize) -> Result<Vec<u8>> {
    let mut reader = reader.take(limit as u64 + 1);
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await?;
    anyhow::ensure!(
        bytes.len() <= limit && bytes.len() as u64 == expected,
        "census metadata length changed"
    );
    Ok(bytes)
}

async fn read_all(mut r: Reader) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).await?;
    Ok(out)
}

/// The HTTP client under the S3 store: our reqwest (the one the daemon and the fleet use, on
/// ring's TLS) rather than the one `object_store` brings, and the one place that decides what
/// an error may say. `object_store` signs in the `Authorization` header, so its errors name the
/// object's URL and no credential; what it would add from the wire is cut here: a connection
/// error goes without its URL, and an error answer's body becomes its S3 error code alone (an
/// S3 error body can echo the access key id and the request's signature).
#[derive(Debug)]
struct Connector;

impl HttpConnector for Connector {
    /// Of the builder's options, `allow_http` is the one that applies: plain HTTP only to an
    /// `http://` endpoint (MinIO in development), HTTPS everywhere else.
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let allow_http = options
            .get_config_value(&object_store::ClientConfigKey::AllowHttp)
            .is_some_and(|v| v == "true");
        let client = reqwest::Client::builder()
            .https_only(!allow_http)
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(STALL)
            .build()
            .map_err(|e| object_store::Error::Generic {
                store: "S3",
                source: Box::new(e.without_url()),
            })?;
        Ok(HttpClient::new(Http(client)))
    }
}

#[derive(Debug)]
struct Http(reqwest::Client);

#[async_trait::async_trait]
impl HttpService for Http {
    async fn call(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        use http_body_util::BodyExt;
        let (head, body) = req.into_parts();
        let url = head
            .uri
            .to_string()
            .parse()
            .map_err(|e| HttpError::new(HttpErrorKind::Unknown, e))?;
        let mut r = reqwest::Request::new(head.method, url);
        *r.headers_mut() = head.headers;
        *r.body_mut() = Some(reqwest::Body::wrap(body));
        let resp: http::Response<reqwest::Body> =
            self.0.execute(r).await.map_err(transport)?.into();
        let (head, body) = resp.into_parts();
        if head.status.is_success() || head.status.is_redirection() {
            let body = HttpResponseBody::new(body.map_err(transport));
            return Ok(HttpResponse::from_parts(head, body));
        }
        // An error answer is small; its code is all that is kept.
        let text = http_body_util::Limited::new(body, 64 << 10)
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        let code = s3_code(&String::from_utf8_lossy(&text)).unwrap_or_default();
        let body = http_body_util::Full::new(bytes::Bytes::from(code))
            .map_err(|never: std::convert::Infallible| match never {});
        Ok(HttpResponse::from_parts(head, HttpResponseBody::new(body)))
    }
}

/// A reqwest error as `object_store` reads it, without the request's URL. The kind decides the
/// retry: a connection that never opened is tried again; a timeout or a cut connection only
/// when the request is idempotent, which every S3 request is in `object_store`, a multipart
/// completion included: one re-sent after its answer was lost fails with `NoSuchUpload`, and
/// the backup is made again. A connection that timed out opening is a connect error (reqwest
/// reports it as both).
fn transport(e: reqwest::Error) -> HttpError {
    let kind = if e.is_connect() {
        HttpErrorKind::Connect
    } else if e.is_timeout() {
        HttpErrorKind::Timeout
    } else if e.is_decode() {
        HttpErrorKind::Decode
    } else {
        HttpErrorKind::Interrupted
    };
    HttpError::new(kind, e.without_url())
}

/// The `<Code>` of an S3 error body: `AccessDenied`, `NoSuchBucket`, `SignatureDoesNotMatch`.
fn s3_code(body: &str) -> Option<String> {
    let start = body.find("<Code>")? + "<Code>".len();
    let len = body[start..].find("</Code>")?;
    let code = &body[start..start + len];
    (!code.is_empty() && code.len() <= 64 && code.chars().all(|c| c.is_ascii_alphanumeric()))
        .then(|| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3(endpoint: &str) -> ObjectStore {
        let once = RetryConfig {
            max_retries: 0,
            ..Default::default()
        };
        ObjectStore::open_with(
            "s3://bucket/prefix",
            endpoint,
            "",
            "AKIDSECRETID",
            "secret-key",
            once,
        )
        .unwrap()
    }

    async fn every_call_fails(store: &ObjectStore) -> Vec<String> {
        let errs = [
            store.put_bytes("a", b"x").await.unwrap_err(),
            store.create_verified_bytes("a", b"x").await.unwrap_err(),
            store
                .put("b", std::io::Cursor::new(vec![0u8; PART + 1]))
                .await
                .unwrap_err(),
            store.get_bytes("a").await.unwrap_err(),
            store.list("a").await.unwrap_err(),
            store.delete("a").await.unwrap_err(),
        ];
        errs.iter().map(|e| format!("{e:#} {e:?}")).collect()
    }

    fn no_credential(msg: &str) {
        assert!(msg.contains("s3 "), "{msg}");
        for leak in ["AKIDSECRETID", "secret-key", "Signature", "X-Amz-"] {
            assert!(!msg.contains(leak), "{leak} in {msg}");
        }
    }

    /// A request that cannot connect says what failed, never a credential.
    #[tokio::test]
    async fn a_failed_connection_never_shows_a_credential() {
        // Nothing listens on port 1: every request fails to connect.
        for msg in every_call_fails(&s3("http://127.0.0.1:1")).await {
            no_credential(&msg);
        }
    }

    /// An error answer keeps its status and S3 code; the rest of its body, where a provider
    /// echoes the access key id and the signature, is never in the error.
    #[tokio::test]
    async fn an_error_answer_says_its_code_and_never_its_body() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let body = "<Error><Code>InvalidAccessKeyId</Code><AWSAccessKeyId>AKIDSECRETID\
                        </AWSAccessKeyId><SignatureProvided>c0ffee</SignatureProvided></Error>";
            let answer = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1 << 16];
                    let _ = c.read(&mut buf).await;
                    let _ = c.write_all(answer.as_bytes()).await;
                });
            }
        });
        for msg in every_call_fails(&s3(&endpoint)).await {
            no_credential(&msg);
            assert!(msg.contains("403"), "{msg}");
            assert!(!msg.contains("c0ffee"), "{msg}");
        }
        let msg = format!("{:#}", s3(&endpoint).get_bytes("a").await.unwrap_err());
        assert!(msg.contains("InvalidAccessKeyId"), "{msg}");
    }

    #[test]
    fn parts_grow_with_the_stream() {
        assert_eq!(parts_for(0), (PART, UPLOADS));
        assert_eq!(parts_for(PART as u64 * TARGET_PARTS), (PART, UPLOADS));
        for bytes in [33_600_000_000, 50_200_000_000, 100 << 30, MAX_STREAM] {
            let (part, uploads) = parts_for(bytes);
            assert!(bytes.div_ceil(part as u64) <= MAX_PARTS, "{bytes}: {part}");
            assert!(part as u64 <= PART_MAX);
            assert!(part * (uploads + 1) <= BUFFERED, "{bytes}");
        }
    }

    #[tokio::test]
    async fn an_oversized_estimate_is_rejected_before_polling_the_stream() {
        let store = s3("http://127.0.0.1:1");
        store.check_upload_size(MAX_STREAM).unwrap();
        let reader = tokio_util::io::StreamReader::new(futures::stream::poll_fn(
            |_| -> std::task::Poll<Option<std::io::Result<bytes::Bytes>>> {
                panic!("read from refused stream")
            },
        ));
        let err = store
            .put_sized("x.zfs", reader, MAX_STREAM + 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("125 GiB"), "{err:#}");
    }

    /// A stand-in for a provider that takes `max` parts an upload: each request is read whole,
    /// and a part past `max` gets an S3 error.
    async fn s3_with_part_limit(max: usize) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        use tokio::io::AsyncBufReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", l.local_addr().unwrap());
        let parts = Arc::new(AtomicUsize::new(0));
        let seen = parts.clone();
        tokio::spawn(async move {
            loop {
                let (c, _) = l.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut c = tokio::io::BufReader::new(c);
                    loop {
                        let mut request = String::new();
                        if c.read_line(&mut request).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            if c.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            let line = line.to_ascii_lowercase();
                            if let Some(v) = line.strip_prefix("content-length:") {
                                length = v.trim().parse().unwrap();
                            }
                        }
                        let mut body = (&mut c).take(length);
                        tokio::io::copy(&mut body, &mut tokio::io::sink())
                            .await
                            .unwrap();
                        let part = request
                            .split_once("partNumber=")
                            .and_then(|(_, rest)| rest.split(['&', ' ']).next())
                            .and_then(|n| n.parse::<usize>().ok());
                        let (status, answer) = match part {
                            Some(n) if n > max => (
                                "400 Bad Request",
                                "<Error><Code>InvalidArgument</Code></Error>",
                            ),
                            Some(n) => {
                                seen.fetch_max(n, Relaxed);
                                ("200 OK", "")
                            }
                            None if request.contains("?uploads") => (
                                "200 OK",
                                "<InitiateMultipartUploadResult><Bucket>bucket</Bucket>\
                                 <Key>k</Key><UploadId>u</UploadId>\
                                 </InitiateMultipartUploadResult>",
                            ),
                            None => (
                                "200 OK",
                                "<CompleteMultipartUploadResult><ETag>\"e\"</ETag>\
                                 </CompleteMultipartUploadResult>",
                            ),
                        };
                        let answer = format!(
                            "HTTP/1.1 {status}\r\nETag: \"e\"\r\nContent-Length: {}\r\n\r\n{answer}",
                            answer.len()
                        );
                        c.get_mut().write_all(answer.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        (endpoint, parts)
    }

    /// A stream of a known size is cut into parts that fit the provider's limit; without its
    /// size the same stream runs out of parts.
    #[tokio::test]
    async fn a_stream_past_the_smallest_parts_completes_within_the_part_limit() {
        let bytes = 9 * PART as u64;
        let stream = || tokio::io::repeat(7).take(bytes);
        // Eight parts at most, so that nine of the smallest do not fit.
        let (endpoint, parts) = s3_with_part_limit(8).await;
        let store = s3(&endpoint);
        let err = store.put("x.zfs", stream()).await.unwrap_err();
        assert!(format!("{err:#}").contains("400"), "{err:#}");
        let n = store
            .put_sized("x.zfs", stream(), 8 * TARGET_PARTS * PART as u64 / 7)
            .await
            .unwrap();
        assert_eq!(n, bytes);
        assert_eq!(parts.load(std::sync::atomic::Ordering::Relaxed), 8);
    }

    #[test]
    fn s3_codes() {
        assert_eq!(
            s3_code("<Error><Code>NoSuchKey</Code><Key>a</Key></Error>").as_deref(),
            Some("NoSuchKey")
        );
        assert_eq!(s3_code("<Code>a b</Code>"), None);
        assert_eq!(s3_code("not xml"), None);
    }

    #[test]
    fn local_sdk_constructor_enables_fsync() {
        let dir = tempfile::tempdir().unwrap();
        let fs = local_filesystem(dir.path().to_str().unwrap()).unwrap();
        // SDK has no getter. Inspect only the fsync field; never print the Debug
        // string, which also contains the configured path.
        let debug = format!("{fs:?}");
        let enabled = debug
            .split("fsync: ")
            .nth(1)
            .and_then(|field| field.split([',', ' ', '}']).next())
            == Some("true");
        assert!(enabled, "the shared SDK constructor must enable fsync");
    }

    #[tokio::test]
    async fn file_store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", dir.path().display()), "", "", "", "").unwrap();
        assert!(store.describe().starts_with("file://"));
        // Over a part: a multipart upload, its parts put together on the disk.
        let data: Vec<u8> = (0..PART + (3 << 20)).map(|i| (i % 251) as u8).collect();
        let n = store
            .put(
                "backups/m_1/root/a.full",
                std::io::Cursor::new(data.clone()),
            )
            .await
            .unwrap();
        assert_eq!(n, data.len() as u64);
        store.put_bytes("backups/m_1/a.json", b"{}").await.unwrap();
        assert_eq!(
            store.get_bytes("backups/m_1/root/a.full").await.unwrap(),
            data
        );
        assert_eq!(store.get_bytes("backups/m_1/a.json").await.unwrap(), b"{}");
        assert_eq!(
            store.list("backups/m_1/").await.unwrap(),
            vec![
                "backups/m_1/a.json".to_string(),
                "backups/m_1/root/a.full".to_string()
            ]
        );
        store.put_bytes("backups/m_10/b.json", b"{}").await.unwrap();
        assert_eq!(store.list("backups/m_1").await.unwrap().len(), 2);
        assert!(store.list("backups/none").await.unwrap().is_empty());
        store.delete("backups/m_1/root/a.full").await.unwrap();
        store.delete("backups/m_1/root/a.full").await.unwrap();
        assert!(store.get("backups/m_1/root/a.full").await.is_err());
        let gone = store.get_bytes_if_present("backups/m_1/root/a.full");
        assert_eq!(gone.await.unwrap(), None);
        let here = store.get_bytes_if_present("backups/m_1/a.json");
        assert_eq!(here.await.unwrap().as_deref(), Some(&b"{}"[..]));
        // No escaping the root.
        assert!(store.get("../etc/passwd").await.is_err());
        assert!(store.put_bytes("a//b", b"").await.is_err());
    }

    #[tokio::test]
    async fn an_immutable_create_replays_matching_bytes_and_refuses_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", dir.path().display()), "", "", "", "").unwrap();
        let key = "fleet/floor/entry";
        let (a, b) = tokio::join!(
            store.create_verified_bytes(key, b"first"),
            store.create_verified_bytes(key, b"other")
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let (winner, loser) = if a.is_ok() {
            (b"first", b"other")
        } else {
            (b"other", b"first")
        };
        store.create_verified_bytes(key, winner).await.unwrap();
        assert!(store.create_verified_bytes(key, loser).await.is_err());
        assert_eq!(store.get_bytes(key).await.unwrap(), winner);
    }

    #[tokio::test]
    async fn census_listing_and_metadata_are_bounded_and_detect_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", dir.path().display()), "", "", "", "").unwrap();
        store.put_bytes("backups/m/a.json", b"123").await.unwrap();
        store.put_bytes("backups/m/b.json", b"4567").await.unwrap();
        store
            .put_bytes("backups-other/protected", b"keep")
            .await
            .unwrap();
        assert!(store.list_bounded("", 1).await.is_err());
        assert!(store.list_bounded("backups", 0).await.is_err());
        assert!(store.list_bounded("backups", 4097).await.is_err());
        let truncated = store.list_bounded("backups", 1).await.unwrap();
        assert_eq!(truncated.objects.len(), 1);
        assert!(!truncated.complete);
        let exact = store.list_bounded("backups", 2).await.unwrap();
        assert!(exact.complete);
        assert_eq!(exact.objects.len(), 2);
        let a = exact
            .objects
            .iter()
            .find(|o| o.key.ends_with("a.json"))
            .unwrap();
        assert_eq!(store.get_bytes_bounded(a, 3).await.unwrap(), b"123");
        assert!(store.get_bytes_bounded(a, 2).await.is_err());
        assert!(store.get_bytes_bounded(a, 0).await.is_err());
        assert!(store.get_bytes_bounded(a, 65537).await.is_err());
        let mut meta = store
            .inner
            .head(&ObjectStore::path(&a.key).unwrap())
            .await
            .unwrap();
        meta.e_tag = Some("x".repeat(1025));
        assert!(ListedObject::of(&meta).is_err());
        meta.e_tag = None;
        meta.location = Path::parse("x".repeat(1025)).unwrap();
        assert!(ListedObject::of(&meta).is_err());
        let mut changed_identity = a.clone();
        changed_identity.identity.push('x');
        assert!(store.get_bytes_bounded(&changed_identity, 3).await.is_err());
        store.put_bytes(&a.key, b"changed-size").await.unwrap();
        assert!(store.get_bytes_bounded(a, 64).await.is_err());
        store.delete(&a.key).await.unwrap();
        assert!(store.get_bytes_bounded(a, 64).await.is_err());
        assert!(
            store
                .list_bounded("backups/missing", 1)
                .await
                .unwrap()
                .complete
        );
        assert_eq!(
            store.get_bytes("backups-other/protected").await.unwrap(),
            b"keep"
        );
    }

    #[tokio::test]
    async fn census_s3_get_only_versions_preserve_list_identity_checks() {
        use http_body_util::BodyExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Clone, Debug)]
        struct VersionedS3(Arc<AtomicBool>);

        impl HttpConnector for VersionedS3 {
            fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
                Ok(HttpClient::new(self.clone()))
            }
        }

        #[async_trait::async_trait]
        impl HttpService for VersionedS3 {
            async fn call(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
                assert_eq!(req.method(), http::Method::GET);
                let list = req
                    .uri()
                    .query()
                    .is_some_and(|query| query.contains("list-type=2"));
                let body = if list {
                    "<ListBucketResult><IsTruncated>false</IsTruncated><Contents>\
                     <Key>backups/m/a.json</Key>\
                     <LastModified>2026-11-03T00:00:00Z</LastModified>\
                     <ETag>\"stable\"</ETag><Size>3</Size>\
                     </Contents></ListBucketResult>"
                } else {
                    assert!(req.uri().path().ends_with("/backups/m/a.json"));
                    "abc"
                };
                let mut response = http::Response::builder()
                    .status(200)
                    .header("content-length", body.len().to_string());
                if !list {
                    response = response
                        .header("last-modified", "Tue, 03 Nov 2026 00:00:00 GMT")
                        .header(
                            "etag",
                            if self.0.load(Ordering::Relaxed) {
                                "\"changed\""
                            } else {
                                "\"stable\""
                            },
                        )
                        .header("x-amz-version-id", "current-version");
                }
                let body = http_body_util::Full::new(bytes::Bytes::from_static(body.as_bytes()))
                    .map_err(|never: std::convert::Infallible| match never {});
                Ok(response.body(HttpResponseBody::new(body)).unwrap())
            }
        }

        // Use the SDK's actual S3 LIST/GET decoders with an in-memory HTTP service.
        // No listening socket, task, credentials from the environment or live bucket.
        let changed = Arc::new(AtomicBool::new(false));
        let inner = AmazonS3Builder::new()
            .with_bucket_name("bucket")
            .with_endpoint("http://fixture.invalid")
            .with_allow_http(true)
            .with_region("fixture")
            .with_skip_signature(true)
            .with_http_connector(VersionedS3(changed.clone()))
            .build()
            .unwrap();
        let store = ObjectStore {
            inner: Arc::new(inner),
            uploads: Arc::new(Semaphore::new(STREAMS)),
            scheme: "s3",
            url: "s3://bucket".into(),
        };
        let listing = store.list_bounded("backups", 1).await.unwrap();
        assert!(listing.complete);
        let listed = &listing.objects[0];
        assert_eq!(store.get_bytes_bounded(listed, 3).await.unwrap(), b"abc");

        let mut meta = object_store::ObjectMeta {
            location: ObjectStore::path(&listed.key).unwrap(),
            last_modified: "2026-11-03T00:00:00Z".parse().unwrap(),
            size: 3,
            e_tag: Some("\"stable\"".into()),
            version: Some("current-version".into()),
        };
        let versioned = ListedObject::of(&meta).unwrap();
        assert_eq!(
            store.get_bytes_bounded(&versioned, 3).await.unwrap(),
            b"abc"
        );
        meta.version = Some("older-version".into());
        let versioned = ListedObject::of(&meta).unwrap();
        assert!(store.get_bytes_bounded(&versioned, 3).await.is_err());

        changed.store(true, Ordering::Relaxed);
        assert!(store.get_bytes_bounded(listed, 3).await.is_err());
    }

    #[tokio::test]
    async fn census_metadata_rejects_truncated_and_oversized_bodies() {
        for body in [b"12".as_slice(), b"1234".as_slice()] {
            let reader: Reader = Box::new(std::io::Cursor::new(body.to_vec()));
            assert!(read_bounded(reader, 3, 3).await.is_err());
        }
        let reader: Reader = Box::new(std::io::Cursor::new(b"123".to_vec()));
        assert_eq!(read_bounded(reader, 3, 3).await.unwrap(), b"123");
    }

    /// Removing the last object prunes only its empty ancestors, never the store root.
    #[tokio::test]
    async fn deleting_local_objects_prunes_empty_directories_below_the_store_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("configured-store");
        std::fs::write(dir.path().join("outside"), b"keep").unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", root.display()), "", "", "", "").unwrap();
        store
            .put_bytes("backups/m_1/root/a.zfs", b"root")
            .await
            .unwrap();
        store
            .put_bytes("backups/m_1/data/a.zfs", b"data")
            .await
            .unwrap();
        store.delete("backups/m_1/root/a.zfs").await.unwrap();
        assert!(!root.join("backups/m_1/root").exists());
        assert_eq!(
            store.get_bytes("backups/m_1/data/a.zfs").await.unwrap(),
            b"data"
        );
        store.delete("backups/m_1/data/a.zfs").await.unwrap();
        assert!(!root.join("backups").exists());
        assert!(root.is_dir());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        assert_eq!(std::fs::read(dir.path().join("outside")).unwrap(), b"keep");
        store.delete("backups/m_1/data/a.zfs").await.unwrap();
        assert!(
            root.is_dir(),
            "an idempotent delete keeps the configured root"
        );
        std::fs::create_dir_all(root.join("older/empty")).unwrap();
        store.delete("older/empty/missing").await.unwrap();
        assert!(
            root.join("older/empty").is_dir(),
            "no scan of older scaffolding"
        );
    }

    /// A nonempty ancestor stops pruning: objects and other files remain untouched.
    #[tokio::test]
    async fn local_directory_cleanup_preserves_sibling_objects_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", dir.path().display()), "", "", "", "").unwrap();
        for key in [
            "backups/m_1/root/gone",
            "backups/m_1/root/kept",
            "backups/m_1/data/kept",
            "backups/m_10/root/kept",
            "registry/kept",
        ] {
            store.put_bytes(key, key.as_bytes()).await.unwrap();
        }
        let unmanaged = dir.path().join("backups/m_1/note");
        std::fs::write(&unmanaged, b"keep file").unwrap();
        store.delete("backups/m_1/root/gone").await.unwrap();
        for key in [
            "backups/m_1/root/kept",
            "backups/m_1/data/kept",
            "backups/m_10/root/kept",
            "registry/kept",
        ] {
            assert_eq!(store.get_bytes(key).await.unwrap(), key.as_bytes());
        }
        store.delete("backups/m_1/root/kept").await.unwrap();
        store.delete("backups/m_1/data/kept").await.unwrap();
        assert!(!dir.path().join("backups/m_1/root").exists());
        assert!(!dir.path().join("backups/m_1/data").exists());
        assert_eq!(std::fs::read(unmanaged).unwrap(), b"keep file");
        assert_eq!(
            store.get_bytes("backups/m_10/root/kept").await.unwrap(),
            b"backups/m_10/root/kept"
        );
        assert_eq!(
            store.get_bytes("registry/kept").await.unwrap(),
            b"registry/kept"
        );
    }

    /// An upload's staged file makes the directory nonempty while another object is deleted.
    #[tokio::test]
    async fn local_cleanup_preserves_an_in_progress_upload_in_the_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", dir.path().display()), "", "", "", "").unwrap();
        store
            .put_bytes("backups/m_1/root/old", b"old")
            .await
            .unwrap();
        let key = ObjectStore::path("backups/m_1/root/new").unwrap();
        let mut upload = store.inner.put_multipart(&key).await.unwrap();
        upload
            .put_part(bytes::Bytes::from_static(b"new").into())
            .await
            .unwrap();
        store.delete("backups/m_1/root/old").await.unwrap();
        assert!(dir.path().join("backups/m_1/root").is_dir());
        upload.complete().await.unwrap();
        assert_eq!(
            store.get_bytes("backups/m_1/root/new").await.unwrap(),
            b"new"
        );
        store.delete("backups/m_1/root/new").await.unwrap();
        assert!(!dir.path().join("backups").exists());
        assert!(dir.path().is_dir());
    }

    /// A stream that fails midway leaves no object and nothing a list shows.
    #[tokio::test]
    async fn a_failed_stream_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ObjectStore::open(&format!("file://{}", dir.path().display()), "", "", "", "").unwrap();
        let died = futures::stream::iter([Err::<bytes::Bytes, _>(std::io::Error::other(
            "zfs send died",
        ))]);
        let broken = std::io::Cursor::new(vec![1u8; 2 * PART + 10])
            .chain(tokio_util::io::StreamReader::new(died));
        let err = store
            .put("backups/m_1/root/x.zfs", broken)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("zfs send died"), "{err:#}");
        assert!(store.list("backups").await.unwrap().is_empty());
        assert!(store.get("backups/m_1/root/x.zfs").await.is_err());
    }

    #[test]
    fn store_urls() {
        assert!(ObjectStore::open("s3://", "", "", "", "").is_err());
        assert!(
            ObjectStore::open("s3://b/p", "", "", "k", "s").is_err(),
            "no endpoint"
        );
        assert!(ObjectStore::open("s3://b/p", "https://s3.example", "", "", "").is_err());
        let s = ObjectStore::open(
            "s3://b/some/prefix/",
            "https://s3.example",
            "fr-par",
            "k",
            "s",
        )
        .unwrap();
        assert_eq!(s.describe(), "s3://b/some/prefix");
        assert!(ObjectStore::open("ftp://x", "", "", "", "").is_err());
        assert!(ObjectStore::open("file://", "", "", "", "").is_err());
    }

    /// Against a real bucket: MinIO in development, a real S3 bucket before a release.
    /// `BRIQYARD_S3_TEST_STORE=s3://bucket/prefix BRIQYARD_S3_TEST_ENDPOINT=… BRIQYARD_S3_TEST_REGION=…
    /// BRIQYARD_S3_ACCESS_KEY=… BRIQYARD_S3_SECRET_KEY=… cargo test -p briqyard-objstore -- --ignored`
    #[tokio::test]
    #[ignore = "needs a bucket"]
    async fn real_bucket_round_trip() {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let store = ObjectStore::open(
            &env("BRIQYARD_S3_TEST_STORE"),
            &env("BRIQYARD_S3_TEST_ENDPOINT"),
            &env("BRIQYARD_S3_TEST_REGION"),
            &env("BRIQYARD_S3_ACCESS_KEY"),
            &env("BRIQYARD_S3_SECRET_KEY"),
        )
        .unwrap();
        let run = format!("test/{}", std::process::id());
        // Two parts and a few bytes: a multipart upload with a short last part.
        let data: Vec<u8> = (0..2 * PART + 5).map(|i| (i % 253) as u8).collect();
        let key = format!("{run}/big.zfs");
        let started = std::time::Instant::now();
        let n = store
            .put(&key, std::io::Cursor::new(data.clone()))
            .await
            .unwrap();
        eprintln!("put {n} bytes in {:?}", started.elapsed());
        assert_eq!(n, data.len() as u64);
        store
            .put_bytes(&format!("{run}/a.json"), b"{}")
            .await
            .unwrap();
        assert_eq!(store.get_bytes(&key).await.unwrap(), data);
        assert_eq!(
            store.list(&run).await.unwrap(),
            vec![format!("{run}/a.json"), key.clone()]
        );
        let missing = store.get_bytes(&format!("{run}/none")).await.unwrap_err();
        eprintln!("a missing object: {missing:#}");
        for k in store.list(&run).await.unwrap() {
            store.delete(&k).await.unwrap();
        }
        store.delete(&key).await.unwrap();
        assert!(store.list(&run).await.unwrap().is_empty());
    }
}

/// A test binary ends with its parent, and in bounded time (briqyard-testing).
#[cfg(test)]
#[ctor::ctor(unsafe)]
fn exit_with_parent() {
    briqyard_testing::exit_with_parent();
}
