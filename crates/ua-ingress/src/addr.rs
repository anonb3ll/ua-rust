//! The address classifier: is an IP address public, and if not, why.
//!
//! This is the one implementation, with two named classes over the same
//! range tables:
//!
//! - [`Class::Public`] (`non_public_reason`, `is_public`): what may be
//!   reached on the public internet. `ua_tools::families::web::non_public_reason`
//!   is a re-export of it, and the web tools, Zulip, the relay's GitHub
//!   client, GitHub REST, Slack and the `Public` outbound policies use it.
//! - [`Class::GlobalUnicastOnly`] (`non_global_unicast_reason`,
//!   `is_global_unicast`): the public class, minus every IPv6 form that
//!   carries an IPv4 address other than mapped and translated (NAT64
//!   `64:ff9b::/32` and 6to4 `2002::/16` whatever they carry).
//!   `ua_server::oauth::cimd::is_public_ip` is a re-export of
//!   `is_global_unicast`: a client metadata document has no business behind
//!   a translator.
//!
//! Refused in both classes, with the reason returned:
//!
//! - IPv4: `0.0.0.0/8` (unspecified), loopback, RFC 1918 private, link-local
//!   (cloud metadata lives there), the shared address space `100.64.0.0/10`,
//!   IETF protocol assignments `192.0.0.0/24`, the documentation ranges,
//!   benchmarking `198.18.0.0/15`, multicast, and `240.0.0.0/4` (reserved,
//!   broadcast included);
//! - IPv6: unspecified, loopback, unique local `fc00::/7`, link-local
//!   `fe80::/10` and the old site-local `fec0::/10`, multicast, everything
//!   outside `2000::/3` (the rest of `64:ff9b::/32` included), documentation
//!   (`2001:db8::/32`, `3fff::/20`) and IETF protocol assignments `2001::/23`
//!   (Teredo included);
//! - IPv6 forms that carry an IPv4 address (mapped, compatible, translated,
//!   NAT64 well-known `64:ff9b::/96`, 6to4) whose IPv4 address is refused
//!   (RFC 8215 local-use NAT64 `64:ff9b:1::/48` is non-globally-routable and
//!   permits non-`/96` RFC 6052 encodings, so it is refused as reserved);
//! - the IPv4-compatible form `::a.b.c.d` whatever it carries: RFC 4291
//!   deprecated it, it sits in `::/8`, which is not routed on the internet,
//!   and no current transition mechanism produces it, so no reachable
//!   destination has such an address.
//!
//! In [`Class::Public`], NAT64 and 6to4 addresses that carry a public IPv4
//! address are public: on an IPv6-only network behind DNS64, every
//! IPv4-only site resolves to a NAT64 address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A named address class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Reachable on the public internet (NAT64 and 6to4 of a public IPv4
    /// address included).
    Public,
    /// [`Class::Public`] without NAT64 and 6to4 forms.
    GlobalUnicastOnly,
}

/// Why `ip` is outside `class`, or `None` when it is inside.
pub fn reason_in(ip: IpAddr, class: Class) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => v4_reason(v4),
        IpAddr::V6(v6) => v6_reason(v6, class),
    }
}

/// Why `ip` is not a public address, or `None` for a public one
/// ([`Class::Public`]).
pub fn non_public_reason(ip: IpAddr) -> Option<&'static str> {
    reason_in(ip, Class::Public)
}

/// True for an address in [`Class::Public`].
pub fn is_public(ip: IpAddr) -> bool {
    non_public_reason(ip).is_none()
}

/// Why `ip` is not plain global unicast, or `None` when it is
/// ([`Class::GlobalUnicastOnly`]).
pub fn non_global_unicast_reason(ip: IpAddr) -> Option<&'static str> {
    reason_in(ip, Class::GlobalUnicastOnly)
}

/// True for an address in [`Class::GlobalUnicastOnly`].
pub fn is_global_unicast(ip: IpAddr) -> bool {
    non_global_unicast_reason(ip).is_none()
}

/// Loopback, in IPv4, IPv6 or IPv4-mapped IPv6 form.
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    }
}

/// Recognize loopback URL hosts without DNS. Callers must still check resolved
/// addresses before sending credentials over cleartext.
pub fn is_loopback_url(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => is_loopback(ip.into()),
        Some(url::Host::Ipv6(ip)) => is_loopback(ip.into()),
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Whether `ip` is inside the network `net`/`prefix` (a prefix longer than
/// the address family allows is clamped). IPv4-mapped IPv6 addresses
/// (`::ffff:a.b.c.d`) are compared as the IPv4 address they carry, on both
/// sides, so a dual-stack listener's `::ffff:127.0.0.1` peer is inside
/// `127.0.0.0/8`. An IPv4 address is never inside an IPv6 network or the
/// other way round.
pub fn in_network(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    let (net, prefix) = match net {
        IpAddr::V6(v6) if prefix >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => (IpAddr::V4(v4), prefix - 96),
            None => (net, prefix),
        },
        other => (other, prefix),
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let shift = 32 - u32::from(prefix.min(32));
            let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let shift = 128 - u32::from(prefix.min(128));
            let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// A private-network address: RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`), the shared address space `100.64.0.0/10` (where
/// carrier-grade NAT and mesh VPNs number hosts), IPv6 unique local
/// `fc00::/7`, and the IPv4-mapped form of the IPv4 ranges. Loopback,
/// link-local (cloud metadata), multicast, documentation and reserved
/// addresses are not private networks.
pub fn is_private_network(ip: IpAddr) -> bool {
    let v4 = |v4: Ipv4Addr| {
        let o = v4.octets();
        v4.is_private() || (o[0] == 100 && (o[1] & 0xC0) == 64)
    };
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => (a.segments()[0] & 0xfe00) == 0xfc00 || a.to_ipv4_mapped().is_some_and(v4),
    }
}

/// Well-known cloud instance-metadata addresses outside link-local, which
/// sit inside ranges a class may otherwise admit: one provider's IPv4
/// metadata service in the shared address space, and three providers' IPv6
/// metadata services in unique local space. (The common `169.254.169.254`
/// and other link-local metadata addresses are refused as link-local.)
const CLOUD_METADATA_V4: &[Ipv4Addr] = &[Ipv4Addr::new(100, 100, 100, 200)];
const CLOUD_METADATA_V6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
];

/// A well-known cloud instance-metadata address outside link-local
/// ([`CLOUD_METADATA_V4`], [`CLOUD_METADATA_V6`]), also inside any IPv6 form
/// that carries an IPv4 address. Every outbound address class refuses it,
/// with the reason `cloud metadata`.
pub fn is_cloud_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => CLOUD_METADATA_V4.contains(&a),
        IpAddr::V6(a) => {
            CLOUD_METADATA_V6.contains(&a) || embedded_v4(a).is_some_and(|v4| CLOUD_METADATA_V4.contains(&v4))
        }
    }
}

/// The IPv4 destination an IPv6 address stands for (mapped, compatible,
/// translated, NAT64 and 6to4 forms).
pub fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let from = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    if s[..6] == [0; 6] && !(s[6] == 0 && s[7] <= 1) {
        return Some(from(s[6], s[7])); // ::a.b.c.d (deprecated compatible form)
    }
    if s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0 {
        return Some(from(s[6], s[7])); // ::ffff:0:a.b.c.d (translated)
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return Some(from(s[6], s[7])); // NAT64 well-known prefix (RFC 6052 64:ff9b::/96)
    }
    if s[0] == 0x2002 {
        return Some(from(s[1], s[2])); // 6to4
    }
    None
}

fn v4_reason(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    if o[0] == 0 {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    if ip.is_private() {
        return Some("private");
    }
    if ip.is_link_local() {
        return Some("link-local (includes cloud metadata)");
    }
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return Some("shared address space");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return Some("IETF protocol assignment");
    }
    if ip.is_documentation() {
        return Some("documentation");
    }
    if o[0] == 198 && (o[1] & 0xFE) == 18 {
        return Some("benchmarking");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    if o[0] >= 240 {
        return Some("reserved");
    }
    None
}

/// Why an IPv6 form that carries a public IPv4 address is still refused in
/// `class`, or `None` when it is judged as that IPv4 address.
fn wrapper_reason(ip: Ipv6Addr, class: Class) -> Option<&'static str> {
    let s = ip.segments();
    if ip.to_ipv4_mapped().is_some() || (s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0) {
        return None;
    }
    if s[..6] == [0; 6] {
        return Some("IPv4-compatible");
    }
    let (form, reason) = if s[0] == 0x64 && s[1] == 0xff9b {
        (true, "NAT64")
    } else if s[0] == 0x2002 {
        (true, "6to4")
    } else {
        // `embedded_v4` knows no other form; refuse rather than guess.
        (false, "embeds an IPv4 address")
    };
    match class {
        Class::Public if form => None,
        _ => Some(reason),
    }
}

fn v6_reason(ip: Ipv6Addr, class: Class) -> Option<&'static str> {
    if let Some(v4) = embedded_v4(ip) {
        return v4_reason(v4).or_else(|| wrapper_reason(ip, class));
    }
    let s = ip.segments();
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return Some("unique local");
    }
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
        return Some("link-local");
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Some("multicast");
    }
    if (s[0] & 0xe000) != 0x2000 {
        return Some("reserved");
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 || s[0] == 0x3fff && s[1] < 0x1000 {
        return Some("documentation");
    }
    if s[0] == 0x2001 && s[1] < 0x0200 {
        return Some("IETF protocol assignment");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(s: &str) -> Option<&'static str> {
        non_public_reason(s.parse().unwrap_or_else(|_| panic!("{s} is not an address")))
    }

    #[test]
    fn loopback_url_check_has_no_dns_fallback() {
        for url in ["http://localhost:4318", "http://127.4.5.6", "http://[::ffff:127.0.0.1]", "http://[::1]"]
        {
            assert!(is_loopback_url(&url::Url::parse(url).unwrap()), "{url}");
        }
        for url in ["https://collector.example.com", "http://localhost.example.com", "file:///example"] {
            assert!(!is_loopback_url(&url::Url::parse(url).unwrap()), "{url}");
        }
    }

    #[test]
    fn cloud_metadata_addresses() {
        for yes in [
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "::ffff:0:100.100.100.200",
            "64:ff9b::100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
        ] {
            assert!(is_cloud_metadata(yes.parse().unwrap()), "{yes}");
        }
        for no in ["100.100.100.201", "100.64.0.1", "fd00:ec2::253", "fd20:ce::1", "fd00::254", "10.0.0.1"] {
            assert!(!is_cloud_metadata(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn private_networks() {
        for yes in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:10.1.2.3",
        ] {
            assert!(is_private_network(yes.parse().unwrap()), "{yes}");
        }
        for no in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "172.32.0.1",
            "100.128.0.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "::10.0.0.1",
        ] {
            assert!(!is_private_network(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn ipv4_table() {
        let table: &[(&str, Option<&str>)] = &[
            ("0.0.0.0", Some("unspecified")),
            ("0.1.2.3", Some("unspecified")),
            ("127.0.0.1", Some("loopback")),
            ("127.255.255.254", Some("loopback")),
            ("10.0.0.1", Some("private")),
            ("172.16.0.1", Some("private")),
            ("172.31.255.255", Some("private")),
            ("192.168.1.1", Some("private")),
            ("169.254.169.254", Some("link-local (includes cloud metadata)")),
            ("169.254.0.1", Some("link-local (includes cloud metadata)")),
            ("100.64.0.1", Some("shared address space")),
            ("100.127.255.255", Some("shared address space")),
            ("192.0.0.8", Some("IETF protocol assignment")),
            ("192.0.2.1", Some("documentation")),
            ("198.51.100.7", Some("documentation")),
            ("203.0.113.9", Some("documentation")),
            ("198.18.0.1", Some("benchmarking")),
            ("198.19.255.255", Some("benchmarking")),
            ("224.0.0.1", Some("multicast")),
            ("239.255.255.250", Some("multicast")),
            ("240.0.0.1", Some("reserved")),
            ("255.255.255.255", Some("reserved")),
            // Public neighbours of the ranges above.
            ("1.1.1.1", None),
            ("8.8.8.8", None),
            ("93.184.215.14", None),
            ("100.63.255.255", None),
            ("100.128.0.0", None),
            ("172.15.255.255", None),
            ("172.32.0.0", None),
            ("198.17.255.255", None),
            ("198.20.0.0", None),
            ("223.255.255.255", None),
        ];
        for (ip, want) in table {
            assert_eq!(reason(ip), *want, "{ip}");
        }
    }

    #[test]
    fn ipv6_table() {
        let table: &[(&str, Option<&str>)] = &[
            ("::", Some("unspecified")),
            ("::1", Some("loopback")),
            ("fc00::1", Some("unique local")),
            ("fd12:3456::1", Some("unique local")),
            ("fe80::1", Some("link-local")),
            ("febf::1", Some("link-local")),
            ("fec0::1", Some("link-local")),
            ("ff02::1", Some("multicast")),
            ("ff0e::1", Some("multicast")),
            ("2001:db8::1", Some("documentation")),
            ("3fff::1", Some("documentation")),
            ("2001::1", Some("IETF protocol assignment")), // Teredo
            ("2001:1ff::1", Some("IETF protocol assignment")),
            ("100::1", Some("reserved")), // discard
            ("4000::1", Some("reserved")),
            ("::2:0:0:1", Some("reserved")),
            // IPv4-mapped: judged as the IPv4 address.
            ("::ffff:127.0.0.1", Some("loopback")),
            ("::ffff:10.0.0.1", Some("private")),
            ("::ffff:169.254.169.254", Some("link-local (includes cloud metadata)")),
            ("::ffff:0.0.0.0", Some("unspecified")),
            ("::ffff:8.8.8.8", None),
            // IPv4-compatible: refused whatever it carries.
            ("::127.0.0.1", Some("loopback")),
            ("::10.0.0.1", Some("private")),
            ("::8.8.8.8", Some("IPv4-compatible")),
            // Translated (SIIT): judged as the IPv4 address.
            ("::ffff:0:127.0.0.1", Some("loopback")),
            ("::ffff:0:192.168.0.1", Some("private")),
            ("::ffff:0:8.8.8.8", None),
            // NAT64 well-known (64:ff9b::/96): judged as the IPv4 address.
            // Local-use 64:ff9b:1::/48 and the rest of 64:ff9b::/32 fall
            // outside 2000::/3 and are refused as reserved.
            ("64:ff9b::7f00:1", Some("loopback")),
            ("64:ff9b::a9fe:a9fe", Some("link-local (includes cloud metadata)")),
            ("64:ff9b::808:808", None),
            ("64:ff9b:1::808:808", Some("reserved")),
            ("64:ff9b:1::a00:1", Some("reserved")),
            ("64:ff9b:2::808:808", Some("reserved")),
            // 6to4: judged as the IPv4 address.
            ("2002:7f00:1::", Some("loopback")),
            ("2002:a00:1::", Some("private")),
            ("2002:808:808::", None),
            // Public.
            ("2606:4700:4700::1111", None),
            ("2a00:1450:4001::1", None),
            ("2001:200::1", None),
            ("3fff:1000::1", None),
        ];
        for (ip, want) in table {
            assert_eq!(reason(ip), *want, "{ip}");
        }
    }

    /// The strict class differs from the public one only on NAT64 and 6to4
    /// forms of a public IPv4 address.
    #[test]
    fn global_unicast_only_table() {
        let table: &[(&str, Option<&str>, Option<&str>)] = &[
            // (address, Class::Public, Class::GlobalUnicastOnly)
            ("64:ff9b::808:808", None, Some("NAT64")),
            ("64:ff9b:1::808:808", Some("reserved"), Some("reserved")),
            ("2002:808:808::", None, Some("6to4")),
            ("64:ff9b::7f00:1", Some("loopback"), Some("loopback")),
            ("2002:a00:1::", Some("private"), Some("private")),
            ("64:ff9b:2::808:808", Some("reserved"), Some("reserved")),
            ("::8.8.8.8", Some("IPv4-compatible"), Some("IPv4-compatible")),
            ("::ffff:8.8.8.8", None, None),
            ("::ffff:0:8.8.8.8", None, None),
            ("8.8.8.8", None, None),
            ("10.0.0.1", Some("private"), Some("private")),
            ("2606:4700:4700::1111", None, None),
            ("3fff::1", Some("documentation"), Some("documentation")),
        ];
        for (ip, public, strict) in table {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(reason_in(ip, Class::Public), *public, "{ip} public");
            assert_eq!(non_global_unicast_reason(ip), *strict, "{ip} global unicast");
            assert_eq!(is_global_unicast(ip), strict.is_none());
        }
    }

    #[test]
    fn loopback_forms() {
        for ip in ["127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.0.0.1", "::", "::127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"] {
            assert!(!is_loopback(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn network_membership() {
        let inside =
            |ip: &str, net: &str, prefix: u8| in_network(ip.parse().unwrap(), net.parse().unwrap(), prefix);
        assert!(inside("127.0.0.1", "127.0.0.1", 32));
        assert!(!inside("127.0.0.2", "127.0.0.1", 32));
        assert!(inside("10.200.3.4", "10.0.0.0", 8));
        assert!(inside("10.200.3.4", "10.1.2.3", 8), "host bits in the network are ignored");
        assert!(!inside("11.0.0.1", "10.0.0.0", 8));
        assert!(inside("203.0.113.9", "0.0.0.0", 0));
        assert!(inside("::1", "::1", 128));
        assert!(!inside("::2", "::1", 128));
        assert!(inside("fd7a:115c:a1e0::5", "fd7a:115c:a1e0::", 48));
        assert!(!inside("fd7a:115c:a1e1::5", "fd7a:115c:a1e0::", 48));
        assert!(inside("2001:db8::1", "::", 0));
        // Mapped forms compare as IPv4, on either side.
        assert!(inside("::ffff:127.0.0.1", "127.0.0.0", 8));
        assert!(inside("127.0.0.1", "::ffff:127.0.0.1", 128));
        assert!(inside("127.0.0.9", "::ffff:127.0.0.0", 104));
        // Families never match each other otherwise.
        assert!(!inside("127.0.0.1", "::1", 128));
        assert!(!inside("::1", "0.0.0.0", 0));
        assert!(!inside("::7f00:1", "127.0.0.0", 8), "the compatible form is not mapped");
        // An out-of-range prefix is clamped.
        assert!(inside("10.0.0.1", "10.0.0.1", 200));
    }

    // --- the two classifiers this one replaced -----------------------------------

    /// `ua_tools::families::web::non_public_reason` before it became a
    /// re-export, kept here verbatim (as a predicate) for the class tests.
    fn legacy_web_refuses(ip: IpAddr) -> bool {
        fn v4(ip: Ipv4Addr) -> bool {
            let o = ip.octets();
            o[0] == 0
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || ip.is_documentation()
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
                || ip.is_multicast()
                || o[0] >= 240
        }
        match ip {
            IpAddr::V4(a) => v4(a),
            IpAddr::V6(a) => {
                if let Some(e) = embedded_v4(a) {
                    return v4(e);
                }
                let s = a.segments();
                a.is_unspecified()
                    || a.is_loopback()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || (s[0] & 0xffc0) == 0xfec0
                    || (s[0] & 0xff00) == 0xff00
                    || (s[0] & 0xe000) != 0x2000
                    || (s[0] == 0x2001 && s[1] == 0x0db8)
                    || (s[0] == 0x3fff && s[1] < 0x1000)
                    || (s[0] == 0x2001 && s[1] < 0x0200)
            }
        }
    }

    /// `ua_server::oauth::cimd::is_public_ip` before it became a re-export,
    /// negated, kept here verbatim for the class tests.
    fn legacy_cimd_refuses(ip: IpAddr) -> bool {
        fn public_v4(ip: Ipv4Addr) -> bool {
            let o = ip.octets();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        fn public_v6(ip: Ipv6Addr) -> bool {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_v4(v4);
            }
            let s = ip.segments();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0)
                || s[0] == 0x2002
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || (s[0] == 0x100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || s[..6] == [0, 0, 0, 0, 0, 0])
        }
        !match ip {
            IpAddr::V4(a) => public_v4(a),
            IpAddr::V6(a) => public_v6(a),
        }
    }

    /// A spread of IPv4 addresses: every first octet, each with second
    /// octets at and around the range boundaries used above.
    fn v4_sample() -> Vec<Ipv4Addr> {
        let mut out = Vec::new();
        for a in 0..=255u8 {
            for b in
                [0u8, 1, 2, 15, 16, 17, 18, 19, 20, 31, 32, 51, 63, 64, 100, 127, 128, 168, 169, 254, 255]
            {
                for (c, d) in [(0u8, 0u8), (0, 1), (0, 8), (2, 1), (100, 7), (113, 9), (255, 255)] {
                    out.push(Ipv4Addr::new(a, b, c, d));
                }
            }
        }
        out
    }

    fn v6_sample() -> Vec<Ipv6Addr> {
        let mut out = Vec::new();
        let firsts: [u16; 24] = [
            0, 0x64, 0x100, 0x1fff, 0x2000, 0x2001, 0x2002, 0x2400, 0x2606, 0x3fff, 0x4000, 0x8000, 0xfc00,
            0xfd00, 0xfe80, 0xfebf, 0xfec0, 0xff00, 0xff02, 0xffff, 0x2a00, 0x3ffe, 0x2003, 0x1,
        ];
        let seconds: [u16; 9] = [0, 1, 0xff9b, 0x0db8, 0x1ff, 0x200, 0xfff, 0x1000, 0x4860];
        for v4 in v4_sample().into_iter().step_by(7) {
            let o = v4.octets();
            let (hi, lo) = (u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]]));
            out.push(v4.to_ipv6_mapped());
            out.push(Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo));
            out.push(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo));
            out.push(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo));
            out.push(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, hi, lo));
            out.push(Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 1));
        }
        for f in firsts {
            for s in seconds {
                for rest in [[0u16; 6], [0, 0, 0, 0, 0, 1], [1, 2, 3, 4, 5, 6], [0xffff; 6]] {
                    out.push(Ipv6Addr::new(f, s, rest[0], rest[1], rest[2], rest[3], rest[4], rest[5]));
                }
            }
        }
        out
    }

    fn corpus() -> Vec<IpAddr> {
        let all: Vec<IpAddr> =
            v4_sample().into_iter().map(IpAddr::V4).chain(v6_sample().into_iter().map(IpAddr::V6)).collect();
        assert!(all.len() > 30_000, "sample too small: {}", all.len());
        all
    }

    /// Classes where [`Class::Public`] is deliberately stricter than the old
    /// web classifier:
    /// - IPv4-compatible `::a.b.c.d` of a public IPv4 address (deprecated, not
    ///   routed);
    /// - RFC 8215 local-use NAT64 `64:ff9b:1::/48` (non-globally-routable, and
    ///   RFC 6052 /48, /56, /64 embeddings put the IPv4 target in `s[3..6]`
    ///   while ignoring `s[6..8]`, #2946).
    fn public_stricter_than_web(ip: IpAddr) -> bool {
        let IpAddr::V6(a) = ip else { return false };
        let s = a.segments();
        s[..6] == [0; 6] || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
    }

    #[test]
    fn nat64_local_use_prefix_is_refused_in_public_class() {
        // Well-known RFC 6052 64:ff9b::/96 of a public IPv4 remains allowed.
        assert!(is_public("64:ff9b::808:808".parse().unwrap()));
        // Well-known /96 of link-local metadata stays refused.
        assert!(!is_public("64:ff9b::a9fe:a9fe".parse().unwrap()));
        // Local-use RFC 8215 64:ff9b:1::/48 is refused even with a public suffix.
        assert!(!is_public("64:ff9b:1::808:808".parse().unwrap()));
        // RFC 6052 /48 local-use encoding 169.254.169.254 in middle segments with 8.8.8.8 suffix.
        assert!(!is_public("64:ff9b:1:a9fe:00a9:fe00:0808:0808".parse().unwrap()));
    }

    #[test]
    fn the_public_class_is_the_old_web_classifier_plus_the_compatible_form() {
        let mut stricter = 0;
        for ip in corpus() {
            let refused = non_public_reason(ip).is_some();
            let web = legacy_web_refuses(ip);
            assert!(refused || !web, "{ip} was refused by the old web classifier");
            if refused && !web {
                assert!(public_stricter_than_web(ip), "{ip}: stricter than the old web classifier");
                stricter += 1;
            }
        }
        assert!(stricter > 0, "the corpus covers the compatible form");
        assert!(is_public("64:ff9b::808:808".parse().unwrap()), "NAT64 of a public address");
    }

    #[test]
    fn the_global_unicast_class_is_a_superset_of_both_old_classifiers() {
        for ip in corpus() {
            let refused = non_global_unicast_reason(ip).is_some();
            let (web, cimd) = (legacy_web_refuses(ip), legacy_cimd_refuses(ip));
            assert!(refused || !web, "{ip} was refused by the old web classifier");
            assert!(refused || !cimd, "{ip} was refused by the old CIMD classifier");
            // And no more than that: exactly the union.
            assert_eq!(refused, web || cimd, "{ip} is outside the union");
        }
    }
}
