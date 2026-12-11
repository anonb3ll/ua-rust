//! WebSocket dials: the byte stream a WebSocket client handshake runs over.
//!
//! [`connect`] takes a WebSocket [`Policy`] ([`Schemes::WssOnly`], or
//! [`Schemes::WsOrWss`] under the loopback test hook) and a URL. It checks
//! the URL against the policy, resolves the host with the policy's connect
//! timeout, refuses the whole dial when any resolved address is outside the
//! policy's address class, connects to the checked addresses only, and for
//! `wss` runs TLS with rustls (ring) and the platform's certificate
//! verifier. Plain `ws` passes [`Policy::check_url`] only under the loopback
//! test hook, so a build without test configuration never dials a
//! non-public address or skips TLS.
//!
//! The caller runs the WebSocket handshake over the returned stream; no
//! byte is sent here except the TLS client hello.

use std::net::IpAddr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncWrite};
use url::Url;

use crate::outbound::{Lookup, OutboundError, resolve_endpoint_with_lookup, system_lookup};
use crate::policy::Policy;

/// A dialled byte stream: TLS for `wss`, plain TCP for `ws` (the loopback
/// test hook only).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Dial `url` under the WebSocket policy `policy` (see the module docs).
pub async fn connect(policy: &Policy, url: &Url) -> Result<Box<dyn Stream>, OutboundError> {
    connect_with_lookup(policy, url, system_lookup()).await
}

/// [`connect`] through `lookup` (deterministic resolver tests).
pub(crate) async fn connect_with_lookup(
    policy: &Policy,
    url: &Url,
    lookup: Lookup,
) -> Result<Box<dyn Stream>, OutboundError> {
    policy.validate()?;
    if !policy.schemes.is_websocket() {
        return Err(OutboundError::InvalidPolicy { policy: policy.name, why: "not a WebSocket policy" });
    }
    policy.check_url(url)?;
    let resolved = resolve_endpoint_with_lookup(url, policy.connect_timeout, lookup).await?;
    // One address outside the class refuses the whole dial, so a mixed
    // answer cannot be raced into a connection to the bad one.
    for a in &resolved.addrs {
        policy.addresses.check(a.ip()).map_err(|reason| OutboundError::AddressRefused {
            host: resolved.host.clone(),
            ip: a.ip(),
            reason,
        })?;
    }
    let tcp =
        tokio::time::timeout(policy.connect_timeout, tokio::net::TcpStream::connect(&resolved.addrs[..]))
            .await
            .map_err(|_| OutboundError::NotSent { why: "connect timed out".into(), timed_out: true })?
            .map_err(|e| OutboundError::NotSent {
                why: format!("connect failed: {}", e.kind()),
                timed_out: false,
            })?;
    if url.scheme() == "ws" {
        return Ok(Box::new(tcp));
    }
    let name = match url.host() {
        Some(url::Host::Domain(d)) => ServerName::try_from(d.to_string())
            .map_err(|_| OutboundError::UrlRefused { policy: policy.name, why: "bad TLS server name" })?,
        Some(url::Host::Ipv4(ip)) => ServerName::IpAddress(IpAddr::V4(ip).into()),
        Some(url::Host::Ipv6(ip)) => ServerName::IpAddress(IpAddr::V6(ip).into()),
        None => return Err(OutboundError::UrlRefused { policy: policy.name, why: "no host" }),
    };
    let not_sent = |why: &str| OutboundError::NotSent { why: why.into(), timed_out: false };
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| not_sent("TLS setup failed"))?
            .with_platform_verifier()
            .map_err(|_| not_sent("TLS setup failed"))?
            .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = tokio::time::timeout(policy.connect_timeout, connector.connect(name, tcp))
        .await
        .map_err(|_| OutboundError::NotSent { why: "TLS handshake timed out".into(), timed_out: true })?
        .map_err(|_| not_sent("TLS handshake failed"))?;
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::Outbound;
    use crate::policy::{Addresses, Hosts, SLACK_SOCKET, Schemes, lookup};

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    /// A resolver answering `addrs` for every name, counting its calls.
    fn fixed(addrs: Vec<IpAddr>, calls: Arc<AtomicUsize>) -> Lookup {
        Arc::new(move |_host: &str| {
            calls.fetch_add(1, Ordering::SeqCst);
            let out: Vec<SocketAddr> = addrs.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
            Box::pin(async move { Ok(out) })
        })
    }

    #[test]
    fn the_slack_socket_policy_admits_only_wss_to_slack_on_the_default_port() {
        let p = SLACK_SOCKET;
        assert!(p.check_url(&url("wss://wss-primary.slack.com/link/?ticket=t")).is_ok());
        assert!(p.check_url(&url("wss://slack.com/")).is_ok());
        for (bad, why) in [
            ("ws://wss-primary.slack.com/", "scheme not allowed"),
            ("https://wss-primary.slack.com/", "scheme not allowed"),
            ("wss://slack.com.example.com/", "host not allowed"),
            ("wss://notslack.com/", "host not allowed"),
            ("wss://example.com/", "host not allowed"),
            ("wss://user:pw@wss-primary.slack.com/", "credentials in the URL"),
            ("wss://user@wss-primary.slack.com/", "credentials in the URL"),
            ("wss://wss-primary.slack.com:8443/", "explicit port not allowed"),
            ("wss://203.0.113.9/", "IP-literal host not allowed"),
            ("wss://[2001:db8::1]/", "IP-literal host not allowed"),
            ("wss://127.0.0.1/", "IP-literal host not allowed"),
        ] {
            assert_eq!(
                p.check_url(&url(bad)),
                Err(OutboundError::UrlRefused { policy: "slack.socket", why }),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_websocket_policy_builds_no_http_client() {
        assert_eq!(lookup("slack.socket").unwrap(), &SLACK_SOCKET);
        for r in [
            Outbound::new(SLACK_SOCKET),
            Outbound::named("slack.socket"),
            Outbound::new(SLACK_SOCKET.loopback_test_hook()),
            Outbound::pinned(SLACK_SOCKET, &url("wss://slack.com/")),
        ] {
            assert!(
                matches!(r, Err(OutboundError::InvalidPolicy { policy: "slack.socket", .. })),
                "an HTTP client from a WebSocket policy"
            );
        }
    }

    #[test]
    fn the_loopback_test_hook_admits_plain_ws_and_loopback_only() {
        let hooked = SLACK_SOCKET.loopback_test_hook();
        assert_eq!(
            (hooked.schemes, hooked.hosts, hooked.addresses, hooked.default_port_only),
            (Schemes::WsOrWss, Hosts::Any, Addresses::PublicOrLoopback, false)
        );
        assert!(hooked.check_url(&url("ws://127.0.0.1:9/")).is_ok());
        assert!(hooked.check_url(&url("wss://[::1]:9/")).is_ok());
        assert!(hooked.check_url(&url("http://127.0.0.1:9/")).is_err(), "still a WebSocket policy");
        assert!(matches!(
            hooked.check_url(&url("ws://10.0.0.1/")),
            Err(OutboundError::AddressRefused { reason: "private", .. })
        ));
    }

    #[tokio::test]
    async fn a_non_public_resolved_address_is_refused_before_any_connection() {
        for addrs in [
            vec!["10.0.0.7".parse().unwrap()],
            vec!["127.0.0.1".parse().unwrap()],
            vec!["169.254.169.254".parse().unwrap()],
            // A mixed answer: the public address is not raced in.
            vec!["203.0.113.9".parse().unwrap(), "192.168.1.4".parse().unwrap()],
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let r = connect_with_lookup(
                &SLACK_SOCKET,
                &url("wss://wss-primary.slack.com/link"),
                fixed(addrs.clone(), calls.clone()),
            )
            .await;
            assert!(matches!(r, Err(OutboundError::AddressRefused { .. })), "{addrs:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "resolved once");
        }
    }

    #[tokio::test]
    async fn a_refused_url_is_never_resolved() {
        let calls = Arc::new(AtomicUsize::new(0));
        let r = connect_with_lookup(
            &SLACK_SOCKET,
            &url("wss://example.com/"),
            fixed(vec!["203.0.113.9".parse().unwrap()], calls.clone()),
        )
        .await;
        assert!(matches!(r, Err(OutboundError::UrlRefused { why: "host not allowed", .. })));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_http_policy_dials_no_websocket() {
        let r = connect(&crate::policy::SLACK_WEB_API, &url("wss://slack.com/")).await;
        assert!(matches!(r, Err(OutboundError::InvalidPolicy { why: "not a WebSocket policy", .. })));
    }

    #[tokio::test]
    async fn the_test_hook_dials_plain_ws_on_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        let hooked = SLACK_SOCKET.loopback_test_hook();
        connect(&hooked, &url(&format!("ws://127.0.0.1:{port}/"))).await.expect("dialled");
        accepted.await.unwrap().unwrap();
        // The same URL without the hook is refused before any dial.
        assert!(matches!(
            connect(&SLACK_SOCKET, &url(&format!("ws://127.0.0.1:{port}/"))).await,
            Err(OutboundError::UrlRefused { why: "scheme not allowed", .. })
        ));
    }
}
