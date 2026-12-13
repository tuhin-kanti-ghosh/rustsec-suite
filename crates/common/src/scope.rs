use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use chrono::{DateTime, Utc};

use crate::ScopeRuleId;

/// Whether a scope rule admits or denies a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeKind {
    Include,
    Exclude,
}

impl ScopeKind {
    /// Stable text form used by storage.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Include => "include",
            Self::Exclude => "exclude",
        }
    }
}

impl FromStr for ScopeKind {
    type Err = ScopeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "include" => Ok(Self::Include),
            "exclude" => Ok(Self::Exclude),
            other => Err(ScopeError::InvalidKind(other.to_owned())),
        }
    }
}

/// Error returned when a scope pattern or kind does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("scope pattern must not be empty")]
    Empty,
    #[error("scope pattern must not contain userinfo")]
    UserInfo,
    #[error("invalid scope kind: {0}")]
    InvalidKind(String),
    #[error("invalid host {value:?}: {reason}")]
    InvalidHost { value: String, reason: &'static str },
    #[error("invalid port {0:?}: expected 1-65535")]
    InvalidPort(String),
    #[error("invalid CIDR {0:?}")]
    InvalidCidr(String),
    #[error("CIDR prefix {prefix} is larger than {max}")]
    PrefixTooLong { prefix: u8, max: u8 },
    #[error("CIDR patterns cannot carry a port")]
    CidrWithPort,
    #[error("IPv6 addresses with a port must be bracketed")]
    UnbracketedIpv6Port,
}

/// One parsed scope pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSpec {
    /// Pattern as entered, trimmed.
    pub pattern: String,
    pub kind: ScopeKind,
    /// Lowercase host, CIDR network address, or IP literal without `*.`.
    pub host: String,
    pub port: Option<u16>,
    pub wildcard: bool,
    pub cidr_prefix: Option<u8>,
}

impl ScopeSpec {
    /// Parses and normalizes one scope pattern.
    pub fn parse(pattern: &str, kind: ScopeKind) -> Result<Self, ScopeError> {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return Err(ScopeError::Empty);
        }
        if pattern.contains('@') {
            return Err(ScopeError::UserInfo);
        }
        if pattern.starts_with('[') {
            return Self::parse_bracketed(pattern, kind);
        }
        if pattern.contains('/') {
            return Self::parse_cidr(pattern, kind);
        }
        if let Ok(addr) = pattern.parse::<IpAddr>() {
            return Ok(Self {
                pattern: pattern.to_owned(),
                kind,
                host: addr.to_string(),
                port: None,
                wildcard: false,
                cidr_prefix: None,
            });
        }
        Self::parse_name(pattern, kind)
    }

    fn parse_bracketed(pattern: &str, kind: ScopeKind) -> Result<Self, ScopeError> {
        let rest = &pattern[1..];
        let Some(close) = rest.find(']') else {
            return Err(invalid_host(pattern, "unterminated IPv6 literal"));
        };
        let addr: Ipv6Addr = rest[..close]
            .parse()
            .map_err(|_| invalid_host(pattern, "invalid IPv6 literal"))?;
        let suffix = &rest[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            let port = suffix
                .strip_prefix(':')
                .ok_or_else(|| invalid_host(pattern, "unexpected text after IPv6 literal"))?;
            Some(parse_port(port)?)
        };
        Ok(Self {
            pattern: pattern.to_owned(),
            kind,
            host: addr.to_string(),
            port,
            wildcard: false,
            cidr_prefix: None,
        })
    }

    fn parse_cidr(pattern: &str, kind: ScopeKind) -> Result<Self, ScopeError> {
        let Some((address, prefix)) = pattern.split_once('/') else {
            return Err(ScopeError::InvalidCidr(pattern.to_owned()));
        };
        if prefix.contains('/') {
            return Err(ScopeError::InvalidCidr(pattern.to_owned()));
        }
        if prefix.contains(':') {
            return Err(ScopeError::CidrWithPort);
        }
        let address: IpAddr = address
            .parse()
            .map_err(|_| ScopeError::InvalidCidr(pattern.to_owned()))?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ScopeError::InvalidCidr(pattern.to_owned()));
        }
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| ScopeError::InvalidCidr(pattern.to_owned()))?;
        let max = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(ScopeError::PrefixTooLong { prefix, max });
        }
        Ok(Self {
            pattern: pattern.to_owned(),
            kind,
            host: mask_address(address, prefix).to_string(),
            port: None,
            wildcard: false,
            cidr_prefix: Some(prefix),
        })
    }

    fn parse_name(pattern: &str, kind: ScopeKind) -> Result<Self, ScopeError> {
        let (wildcard, rest) = match pattern.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        if rest.contains('*') {
            return Err(invalid_host(
                pattern,
                "wildcard is only allowed as a leading `*.`",
            ));
        }
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err(ScopeError::UnbracketedIpv6Port);
                }
                (host, Some(parse_port(port)?))
            }
            None => (rest, None),
        };
        let host = normalize_host(host);
        validate_hostname(&host)?;
        Ok(Self {
            pattern: pattern.to_owned(),
            kind,
            host,
            port,
            wildcard,
            cidr_prefix: None,
        })
    }
}

/// One scope rule: a parsed spec plus identity and creation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeRule {
    pub id: ScopeRuleId,
    pub spec: ScopeSpec,
    pub created_at: DateTime<Utc>,
}

impl ScopeRule {
    /// Returns whether `host` and `port` satisfy this rule's spec.
    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        let spec = &self.spec;
        if let Some(prefix) = spec.cidr_prefix {
            let Ok(addr) = host.parse::<IpAddr>() else {
                return false;
            };
            if !cidr_contains(&spec.host, prefix, addr) {
                return false;
            }
        } else if spec.wildcard {
            let suffix = format!(".{}", spec.host);
            let host = normalize_host(host);
            if !host.ends_with(&suffix) || host.len() == suffix.len() {
                return false;
            }
        } else if normalize_host(host) != spec.host {
            return false;
        }
        spec.port.is_none_or(|rule_port| rule_port == port)
    }
}

/// Ordered scope rules plus the private-target opt-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopePolicy {
    pub rules: Vec<ScopeRule>,
    pub allow_private_targets: bool,
}

impl ScopePolicy {
    /// Checks host rules. Any matching exclude wins; otherwise an include must match.
    pub fn check_host(&self, host: &str, port: u16) -> Result<(), ScopeBlock> {
        let mut included = false;
        for rule in &self.rules {
            if rule.matches(host, port) {
                match rule.spec.kind {
                    ScopeKind::Exclude => return Err(ScopeBlock::Excluded),
                    ScopeKind::Include => included = true,
                }
            }
        }
        if included {
            Ok(())
        } else {
            Err(ScopeBlock::NotListed)
        }
    }

    /// Checks resolved addresses when private targets have not been opted in.
    pub fn check_resolved(&self, addrs: &[IpAddr]) -> Result<(), ScopeBlock> {
        if self.allow_private_targets {
            return Ok(());
        }
        for &addr in addrs {
            if is_restricted_address(addr) {
                return Err(ScopeBlock::PrivateAddress(addr));
            }
        }
        Ok(())
    }
}

/// Why scope or target policy blocked a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeBlock {
    NotListed,
    Excluded,
    PrivateAddress(IpAddr),
}

/// Lowercases a host and strips exactly one trailing dot.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    let mut host = host.trim().to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    host
}

/// Returns whether an address is loopback, private, link-local, broadcast,
/// multicast, unspecified, unique-local, or an IPv4-mapped IPv6 form of one.
#[must_use]
pub fn is_restricted_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => is_restricted_v4(addr),
        IpAddr::V6(addr) => {
            if let Some(mapped) = addr.to_ipv4_mapped() {
                return is_restricted_v4(mapped);
            }
            addr.is_loopback()
                || addr.is_unspecified()
                || addr.is_multicast()
                || (addr.segments()[0] & 0xfe00) == 0xfc00
                || (addr.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_restricted_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
}

fn parse_port(value: &str) -> Result<u16, ScopeError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ScopeError::InvalidPort(value.to_owned()));
    }
    match value.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(ScopeError::InvalidPort(value.to_owned())),
    }
}

fn validate_hostname(host: &str) -> Result<(), ScopeError> {
    if host.is_empty() {
        return Err(invalid_host(host, "host must not be empty"));
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err(invalid_host(host, "host contains an empty label"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid_host(host, "host contains an invalid character"));
        }
    }
    Ok(())
}

fn invalid_host(value: &str, reason: &'static str) -> ScopeError {
    ScopeError::InvalidHost {
        value: value.to_owned(),
        reason,
    }
}

fn cidr_contains(network: &str, prefix: u8, addr: IpAddr) -> bool {
    match (network.parse::<IpAddr>(), addr) {
        (Ok(IpAddr::V4(network)), IpAddr::V4(addr)) => {
            (u32::from(addr) & v4_mask(prefix)) == u32::from(network)
        }
        (Ok(IpAddr::V6(network)), IpAddr::V6(addr)) => {
            (u128::from(addr) & v6_mask(prefix)) == u128::from(network)
        }
        _ => false,
    }
}

fn mask_address(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => IpAddr::V4(Ipv4Addr::from(u32::from(addr) & v4_mask(prefix))),
        IpAddr::V6(addr) => IpAddr::V6(Ipv6Addr::from(u128::from(addr) & v6_mask(prefix))),
    }
}

fn v4_mask(prefix: u8) -> u32 {
    let shift = 32 - u32::from(prefix).min(32);
    u32::MAX.checked_shl(shift).unwrap_or(0)
}

fn v6_mask(prefix: u8) -> u128 {
    let shift = 128 - u32::from(prefix).min(128);
    u128::MAX.checked_shl(shift).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str, kind: ScopeKind) -> ScopeRule {
        ScopeRule {
            id: crate::ScopeRuleId::generate(),
            spec: ScopeSpec::parse(pattern, kind).unwrap(),
            created_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn parses_supported_patterns() {
        let spec = ScopeSpec::parse("*.example.com:8443", ScopeKind::Include).unwrap();
        assert_eq!(spec.host, "example.com");
        assert!(spec.wildcard);
        assert_eq!(spec.port, Some(8443));

        assert_eq!(
            ScopeSpec::parse("10.0.0.0/8", ScopeKind::Include)
                .unwrap()
                .cidr_prefix,
            Some(8)
        );
        assert!(ScopeSpec::parse("[::1]:8080", ScopeKind::Include).is_ok());
        assert!(ScopeSpec::parse("10.0.0.0/8:80", ScopeKind::Include).is_err());
        assert!(ScopeSpec::parse("**.example.com", ScopeKind::Include).is_err());
    }

    #[test]
    fn wildcard_matches_subdomains_not_apex() {
        let rule = rule("*.example.com", ScopeKind::Include);
        assert!(rule.matches("a.example.com", 80));
        assert!(!rule.matches("example.com", 80));
    }

    #[test]
    fn excludes_win_and_empty_includes_deny() {
        let policy = ScopePolicy {
            allow_private_targets: false,
            rules: vec![
                rule("example.com", ScopeKind::Include),
                rule("secret.example.com", ScopeKind::Exclude),
            ],
        };
        assert_eq!(policy.check_host("example.com", 80), Ok(()));
        assert_eq!(
            policy.check_host("secret.example.com", 80),
            Err(ScopeBlock::Excluded)
        );
        let empty = ScopePolicy {
            allow_private_targets: false,
            rules: vec![],
        };
        assert_eq!(
            empty.check_host("example.com", 80),
            Err(ScopeBlock::NotListed)
        );
    }

    #[test]
    fn private_targets_need_opt_in_and_mixed_answers_block() {
        let policy = ScopePolicy {
            allow_private_targets: false,
            rules: vec![rule("example.com", ScopeKind::Include)],
        };
        let private: IpAddr = "192.168.1.10".parse().unwrap();
        assert_eq!(
            policy.check_resolved(&[private]),
            Err(ScopeBlock::PrivateAddress(private))
        );
        let mixed = ScopePolicy {
            allow_private_targets: false,
            rules: vec![],
        };
        assert!(
            mixed
                .check_resolved(&["93.184.216.34".parse().unwrap(), private])
                .is_err()
        );
        let allowed = ScopePolicy {
            allow_private_targets: true,
            rules: vec![],
        };
        assert_eq!(allowed.check_resolved(&[private]), Ok(()));
    }

    #[test]
    fn restricted_ranges_include_loopback_link_local_and_metadata() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "fe80::1",
            "::1",
            "0.0.0.0",
            "255.255.255.255",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_restricted_address(ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_restricted_address("93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn ipv4_cidr_matches_only_the_network() {
        assert_eq!(rule("10.1.2.3/8", ScopeKind::Include).spec.host, "10.0.0.0");
        let rule = rule("10.0.0.0/8", ScopeKind::Include);
        assert!(rule.matches("10.1.2.3", 80));
        assert!(rule.matches("10.255.255.255", 80));
        assert!(!rule.matches("11.0.0.0", 80));
        assert!(!rule.matches("example.com", 80));
    }

    #[test]
    fn ipv6_cidr_matches_only_the_network() {
        let rule = rule("2001:db8::/32", ScopeKind::Include);
        assert!(rule.matches("2001:db8:1::1", 443));
        assert!(!rule.matches("2001:db9::1", 443));
        assert!(!rule.matches("10.1.2.3", 443));
    }

    #[test]
    fn rule_port_matches_any_or_exact() {
        let any = rule("example.com", ScopeKind::Include);
        assert!(any.matches("example.com", 80));
        assert!(any.matches("example.com", 8443));

        let only = rule("example.com:8443", ScopeKind::Include);
        assert!(only.matches("example.com", 8443));
        assert!(!only.matches("example.com", 80));
    }

    #[test]
    fn normalize_host_lowercases_and_strips_one_dot() {
        assert_eq!(normalize_host("Example.COM."), "example.com");
        assert_eq!(normalize_host("example.com.."), "example.com.");
        assert_eq!(normalize_host("EXAMPLE.com"), "example.com");
    }
}
