//! What a pull dials (ADR 0201): public addresses, and the configured mirrors and registries
//! wherever they are. Every request of the registry client goes through here, the login
//! service and each redirect included, and an address is checked where it is connected to.
//! Nothing a registry sends is repeated in an error.

use super::client::client_config;
use http::header::{HeaderMap, AUTHORIZATION, COOKIE, HOST, LOCATION, WWW_AUTHENTICATE};
use http::Method;
use http_auth::ChallengeParser;
use http_body_util::{BodyExt, Collected, LengthLimitError, Limited};
use oci_client::errors::{OciDistributionError, OciErrorCode};
use oci_client::secrets::RegistryAuth;
use oci_client::transport::{Body, BoxError, EffectiveUrl, NoRedirect, Request, Response};
use oci_client::{Client, Reference};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::{Origin, Url};

/// A connect that does not complete within this fails that source.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_REDIRECTS: usize = 10;

/// The most of an answer that is held in memory whole: a manifest, a login, an error. A blob
/// is streamed to a writer with its own bound.
const HELD_BYTES: usize = 4 << 20;

/// A request not made: it would have left the public internet.
#[derive(Debug, thiserror::Error)]
#[error("the address is not public")]
pub(super) struct Refused;

#[derive(Clone)]
pub(super) struct Dialer {
    /// Connects to public addresses alone.
    public: reqwest::Client,
    /// Connects to the configured origins, whatever their addresses.
    configured: reqwest::Client,
    origins: Arc<[Origin]>,
    /// The hosts spoken to over HTTP.
    plain: Arc<[String]>,
}

/// The login service a registry last named.
type Named = Arc<Mutex<Option<Url>>>;

/// One source's requests in one pull. A registry may have its login on another origin
/// (`gitlab.com` for `registry.gitlab.com`), where the client library sends none unless told: the
/// one the registry's challenge names is kept, and `retrust` tells it.
pub(super) struct Session {
    /// For what the client library holds whole: every answer is bounded.
    pub manifests: Client,
    /// For blobs, which are streamed to a writer with its own bound.
    blobs: Client,
    dialer: Dialer,
    named: Named,
    retrusted: bool,
}

impl Session {
    /// The client that pulls a blob of `image`. It asks for no manifest, so it is told the
    /// login here.
    pub async fn blobs(&self, image: &Reference, auth: &RegistryAuth) -> &Client {
        self.blobs
            .store_auth_if_needed(image.resolve_registry(), auth)
            .await;
        &self.blobs
    }

    /// Whether what `err` refused is worth asking again: the client now sends the login to the
    /// service the registry named. Once.
    pub fn retrust(&mut self, err: &OciDistributionError) -> bool {
        let OciDistributionError::UntrustedTokenRealm { registry } = err else {
            return false;
        };
        let named = self.named.lock().unwrap().clone();
        let Some(realm) = named.filter(|_| !self.retrusted) else {
            return false;
        };
        let config = || {
            let mut config = client_config(self.dialer.plain.to_vec());
            config
                .trusted_token_origins
                .insert(registry.clone(), vec![realm.clone()]);
            config
        };
        self.manifests = self.dialer.client(config(), self.named.clone(), false);
        self.blobs = self.dialer.client(config(), self.named.clone(), true);
        self.retrusted = true;
        true
    }
}

impl Dialer {
    /// `configured`: the mirrors and registries of the daemon's config, those in `plain` spoken
    /// to over HTTP. A connection silent for `read_timeout` is given up.
    pub fn new(
        plain: &[String],
        configured: &[Url],
        read_timeout: Duration,
    ) -> reqwest::Result<Self> {
        let client = || {
            reqwest::Client::builder()
                // A proxy would be the one to choose the address.
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(read_timeout)
        };
        Ok(Self {
            public: client().dns_resolver(Arc::new(PublicNames)).build()?,
            configured: client().build()?,
            origins: configured.iter().map(Url::origin).collect(),
            plain: plain.into(),
        })
    }

    /// The hosts spoken to over HTTP.
    pub fn plain(&self) -> &[String] {
        &self.plain
    }

    pub fn session(&self) -> Session {
        let named = Named::default();
        let config = || client_config(self.plain.to_vec());
        Session {
            manifests: self.client(config(), named.clone(), false),
            blobs: self.client(config(), named.clone(), true),
            dialer: self.clone(),
            named,
            retrusted: false,
        }
    }

    /// A registry client whose every request is made here; `streams` when what it asks for is
    /// streamed.
    fn client(
        &self,
        config: oci_client::client::ClientConfig,
        named: Named,
        streams: bool,
    ) -> Client {
        let dialer = self.clone();
        let transport = tower::service_fn(move |request| {
            let (dialer, named) = (dialer.clone(), named.clone());
            async move { dialer.send(request, &named, streams).await }
        });
        Client::new_with_transport(config, transport)
    }

    /// The client that may dial `url`.
    fn client_for(&self, url: &Url) -> Result<&reqwest::Client, Refused> {
        let plain = matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none();
        if !plain {
            return Err(Refused);
        }
        if self.origins.contains(&url.origin()) {
            return Ok(&self.configured);
        }
        // A name is checked as it resolves; an address written out is checked here.
        match url.host() {
            Some(url::Host::Domain(_)) => Ok(&self.public),
            Some(url::Host::Ipv4(ip)) if allowed(ip.into()) => Ok(&self.public),
            Some(url::Host::Ipv6(ip)) if allowed(ip.into()) => Ok(&self.public),
            _ => Err(Refused),
        }
    }

    /// One request of a pull. Redirects are followed here, so that each is checked.
    async fn send(
        &self,
        request: Request,
        named: &Named,
        streams: bool,
    ) -> Result<Response, BoxError> {
        let follows = request.extensions().get::<NoRedirect>().is_none();
        // A login is held whole, whatever asked for it.
        let held = !streams || !follows;
        let method = request.method().clone();
        if method != Method::GET && method != Method::HEAD {
            return Err("a pull only reads".into());
        }
        let mut headers = request.headers().clone();
        let mut url = Url::parse(&request.uri().to_string())?;
        let asked = url.origin();
        for _ in 0..=MAX_REDIRECTS {
            let response = self
                .client_for(&url)?
                .request(method.clone(), url.clone())
                .headers(headers.clone())
                .send()
                .await
                // A redirect's URL can carry a signature.
                .map_err(reqwest::Error::without_url)?;
            let status = response.status().as_u16();
            if follows && matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(to) = response.headers().get(LOCATION) {
                    let next = url.join(to.to_str()?)?;
                    if next.origin() != url.origin() {
                        for name in [AUTHORIZATION, COOKIE, HOST] {
                            headers.remove(name);
                        }
                    }
                    url = next;
                    continue;
                }
            }
            // The library answers a challenge of the origin it asked, redirected or not.
            if status == 401 && url.origin() == asked {
                if let Some(realm) = realm(response.headers()) {
                    *named.lock().unwrap() = Some(realm);
                }
            }
            let (parts, body) = http::Response::from(response).into_parts();
            let body = if !(200..300).contains(&status) {
                // The status is what matters: an error too long to hold says nothing more.
                let held = Limited::new(body, HELD_BYTES).collect().await;
                Body::from_bytes(held.map(Collected::to_bytes).unwrap_or_default())
            } else if held {
                Body::wrap(Limited::new(body, HELD_BYTES))
            } else {
                Body::wrap(body)
            };
            let mut response = Response::from_parts(parts, body);
            response
                .extensions_mut()
                .insert(EffectiveUrl(url.as_str().parse()?));
            return Ok(response);
        }
        Err("too many redirects".into())
    }
}

/// The origin of the login service a challenge names over HTTPS, read as the client library
/// reads it.
fn realm(headers: &HeaderMap) -> Option<Url> {
    let challenge = headers.get(WWW_AUTHENTICATE)?.to_str().ok()?;
    let realm = ChallengeParser::new(challenge)
        .map_while(std::result::Result::ok)
        .filter(|c| c.scheme.eq_ignore_ascii_case("bearer"))
        .flat_map(|c| c.params)
        .find(|(name, _)| name.eq_ignore_ascii_case("realm"))?
        .1
        .to_unescaped();
    let realm = Url::parse(&realm).ok().filter(|r| r.scheme() == "https")?;
    Url::parse(&realm.origin().ascii_serialization()).ok()
}

/// Names resolved to their public addresses alone: what is connected to is what was checked.
struct PublicNames;

impl Resolve for PublicNames {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = found.filter(|a| allowed(a.ip())).collect();
            if public.is_empty() {
                return Err(Refused.into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

fn allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_v4(ip) && !ours(ip.into()),
        IpAddr::V6(ip) => public_v6(ip) && !ours(ip.into()),
    }
}

/// Outside every block of the special-purpose address registry (RFC 6890), and multicast.
pub(super) fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224.., _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

/// A global unicast address (2000::/3) that is no tunnel, protocol or documentation block.
/// Mapped and translated IPv4 addresses are outside 2000::/3.
pub(super) fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    a & 0xe000 == 0x2000
        && !matches!(
            (a, b),
            (0x2001, 0..=0x01ff) | (0x2001, 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
        )
}

/// Whether `ip` is an address of this host: a service listening on every address is reachable
/// there from the host itself, whatever is let in from outside.
fn ours(ip: IpAddr) -> bool {
    // Not knowing is refusing.
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else {
        return true;
    };
    interfaces.filter_map(|i| i.address).any(|a| {
        let v4 = a.as_sockaddr_in().map(|a| IpAddr::from(a.ip()));
        let v6 = a.as_sockaddr_in6().map(|a| IpAddr::from(a.ip()));
        v4.or(v6) == Some(ip)
    })
}

/// A registry's failure in our words. What it sent stays out: an error reaches the customer.
pub(super) fn said(err: &OciDistributionError) -> String {
    use OciDistributionError as E;
    match err {
        E::RegistryError { code, envelope, .. } => {
            let codes: Vec<String> = envelope
                .errors
                .iter()
                .filter(|e| !matches!(e.code, OciErrorCode::Other(_)))
                .take(3)
                .map(|e| format!(" {:?}", e.code))
                .collect();
            format!("the registry answered {code}{}", codes.concat())
        }
        E::ServerError { code, .. } => format!("the registry answered {code}"),
        E::AuthenticationFailure { status, .. } => format!("the login was answered {status}"),
        E::UnauthorizedError { .. } => "not authorized".into(),
        E::UntrustedTokenRealm { .. } => "the registry's login service is not usable".into(),
        E::ImageManifestNotFoundError(_) => "no image for this host's platform".into(),
        E::DigestError(_) => "what was sent is not what its digest says".into(),
        E::TransportError(err) => failed(err.as_ref()).into(),
        E::IoError(err) => format!("the transfer failed: {}", err.kind()),
        _ => "the registry's answer was not understood".into(),
    }
}

/// Why a request had no answer.
fn failed(err: &(dyn std::error::Error + 'static)) -> &'static str {
    let mut next = Some(err);
    while let Some(e) = next {
        if e.is::<Refused>() {
            return "it led to an address that is not public";
        }
        if e.is::<LengthLimitError>() {
            return "it sent more than it may";
        }
        if e.downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_timeout)
        {
            return "no answer in time";
        }
        next = e.source();
    }
    "the connection failed"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::tests::{answering, trap};
    use http::StatusCode;
    use std::sync::atomic::Ordering;

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn only_addresses_of_the_public_internet_are_allowed() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "64:ff9b::a00:1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::1",
            "3fff::1",
        ] {
            assert!(!allowed(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.3.1",
            "2606:4700::1111",
            "2a00:1450:4007::1",
        ] {
            assert!(allowed(ip.parse().unwrap()), "{ip}");
        }
        assert!(ours("127.0.0.1".parse().unwrap()));
    }

    fn get(url: &str) -> Request {
        http::Request::get(url)
            .header(AUTHORIZATION, "Basic c2VjcmV0")
            .body(Body::empty())
            .unwrap()
    }

    fn configured(hosts: &[&str]) -> Dialer {
        let urls: Vec<Url> = hosts
            .iter()
            .map(|h| Url::parse(&format!("http://{h}")).unwrap())
            .collect();
        Dialer::new(&[], &urls, TIMEOUT).unwrap()
    }

    async fn send(dialer: &Dialer, url: &str) -> Result<Response, BoxError> {
        dialer.send(get(url), &Named::default(), false).await
    }

    async fn stream(dialer: &Dialer, url: &str) -> Response {
        dialer
            .send(get(url), &Named::default(), true)
            .await
            .unwrap()
    }

    /// What the client library holds whole is bounded; a blob is not held.
    #[tokio::test]
    async fn an_answer_held_in_memory_is_bounded() {
        let long: &'static str = "x".repeat(HELD_BYTES + 1).leak();
        let status = StatusCode::OK;
        let ok = answering(status, HOST, "x", long).await;
        let failing = answering(StatusCode::INTERNAL_SERVER_ERROR, HOST, "x", long).await;
        let dialer = configured(&[&ok, &failing]);
        let response = send(&dialer, &format!("http://{ok}/v2/a/manifests/1"))
            .await
            .unwrap();
        let err = response.into_body().collect().await.unwrap_err();
        assert_eq!(failed(err.as_ref()), "it sent more than it may");
        let response = stream(&dialer, &format!("http://{ok}/v2/a/blobs/b")).await;
        let blob = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(blob.len(), long.len());
        let response = stream(&dialer, &format!("http://{failing}/v2/a/blobs/b")).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let held = response.into_body().collect().await.unwrap().to_bytes();
        assert!(held.is_empty());
    }

    /// Asked for directly, by a name, in another spelling or through a redirect.
    #[tokio::test]
    async fn nothing_off_the_public_internet_is_connected_to() {
        let (inner, hits) = trap().await;
        let port = inner.rsplit_once(':').unwrap().1;
        for target in [
            format!("http://{inner}/"),
            format!("http://localhost:{port}/"),
            format!("http://2130706433:{port}/"),
            format!("http://[::1]:{port}/"),
            format!("http://[::ffff:127.0.0.1]:{port}/"),
            format!("http://user@{inner}/"),
            "file:///etc/hostname".to_string(),
        ] {
            let registry = answering(StatusCode::TEMPORARY_REDIRECT, LOCATION, &target, "").await;
            let dialer = configured(&[&registry]);
            let mut urls = vec![format!("http://{registry}/v2/")];
            if target.starts_with("http") {
                urls.push(target.clone());
            }
            for url in urls {
                let err = send(&dialer, &url).await.unwrap_err();
                assert_eq!(
                    failed(err.as_ref()),
                    "it led to an address that is not public",
                    "{url} to {target}: {err}"
                );
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_redirect_to_another_origin_carries_no_login() {
        let other = answering(StatusCode::OK, HOST, "x", "").await;
        let target = format!("http://{other}/blob");
        let registry = answering(StatusCode::TEMPORARY_REDIRECT, LOCATION, &target, "").await;
        let dialer = configured(&[&registry, &other]);
        let response = send(&dialer, &format!("http://{registry}/v2/"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // What the last server was sent comes back in its answer.
        assert_eq!(response.headers().get("x-had-login").unwrap(), "no");
        let effective = &response.extensions().get::<EffectiveUrl>().unwrap().0;
        assert_eq!(effective.to_string(), target);
    }
}
