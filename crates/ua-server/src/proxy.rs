//! Whose forwarded headers the hub believes.
//!
//! The hub listens on loopback and every local process connects from there
//! too, so a loopback peer proves nothing about who is calling. The
//! `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` headers are
//! honoured only when the TCP peer is inside `trusted_proxies` (empty by
//! default, so they are ignored everywhere). Without connection info (an
//! in-process router, as in tests) no peer is known and nothing is trusted.

use std::net::{IpAddr, SocketAddr};

use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};
use ua_core::Config;
use ua_ingress::addr;

/// The TCP peer of a request, when the server recorded connection info.
pub fn peer_ip(ext: &Extensions) -> Option<IpAddr> {
    ext.get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(a)| a.ip())
}

/// Whether `peer` is a configured trusted proxy. An unknown peer is not.
pub fn is_trusted(cfg: &Config, peer: Option<IpAddr>) -> bool {
    let Some(peer) = peer else { return false };
    cfg.trusted_proxy_nets().into_iter().any(|(net, prefix)| addr::in_network(peer, net, prefix))
}

/// The entry the nearest proxy wrote in a forwarded header: the last
/// comma-separated value of the last header line, trimmed. Earlier entries
/// were supplied by the client or by hops the hub does not know.
pub fn forwarded_last<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get_all(name)
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The `trusted_proxies` entries that admit a loopback peer. With one, any
/// local process can choose the forwarded client address, host and scheme
/// it is judged by (`ua doctor` warns).
pub fn loopback_entries(cfg: &Config) -> Vec<String> {
    let v4: IpAddr = [127, 0, 0, 1].into();
    let v6: IpAddr = std::net::Ipv6Addr::LOCALHOST.into();
    cfg.trusted_proxies
        .iter()
        .filter(|e| {
            ua_core::config::parse_ip_net(e).is_ok_and(|(net, prefix)| {
                addr::is_loopback(net)
                    || addr::in_network(v4, net, prefix)
                    || addr::in_network(v6, net, prefix)
            })
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(proxies: &[&str]) -> Config {
        Config { trusted_proxies: proxies.iter().map(|s| s.to_string()).collect(), ..Config::default() }
    }

    #[test]
    fn only_listed_peers_are_trusted_and_an_unknown_peer_never_is() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert!(!is_trusted(&Config::default(), ip("127.0.0.1")), "nothing is trusted by default");
        let c = cfg(&["10.0.0.0/8", "::1"]);
        assert!(is_trusted(&c, ip("10.9.8.7")));
        assert!(is_trusted(&c, ip("::1")));
        assert!(!is_trusted(&c, ip("127.0.0.1")));
        assert!(!is_trusted(&c, None), "no connection info means no trust");
        assert!(!is_trusted(&cfg(&["0.0.0.0/0", "::/0"]), None));
    }

    #[test]
    fn the_nearest_proxys_entry_is_the_last_one() {
        let mut h = HeaderMap::new();
        assert_eq!(forwarded_last(&h, "x-forwarded-for"), None);
        h.append("x-forwarded-for", "203.0.113.1, 198.51.100.7 ".parse().unwrap());
        assert_eq!(forwarded_last(&h, "x-forwarded-for"), Some("198.51.100.7"));
        h.append("x-forwarded-for", "192.0.2.4".parse().unwrap());
        assert_eq!(forwarded_last(&h, "x-forwarded-for"), Some("192.0.2.4"));
        h.insert("x-forwarded-proto", "http, ".parse().unwrap());
        assert_eq!(forwarded_last(&h, "x-forwarded-proto"), None);
    }

    #[test]
    fn loopback_entries_are_named() {
        assert!(loopback_entries(&Config::default()).is_empty());
        let c = cfg(&["10.0.0.0/8", "127.0.0.1", "::1", "0.0.0.0/0", "fd7a:115c:a1e0::/48", "::/0"]);
        assert_eq!(loopback_entries(&c), vec!["127.0.0.1", "::1", "0.0.0.0/0", "::/0"]);
    }
}
