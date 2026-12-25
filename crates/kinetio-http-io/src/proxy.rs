//! Reaching servers through an HTTP proxy.
//!
//! A request for a plain `http` URL is given to the proxy whole, with the
//! full URL in its first line; one for `https` goes through a tunnel that
//! `CONNECT` opens, so the proxy sees the host's name and nothing else.

use std::net::{IpAddr, Ipv6Addr};

use kinetio_http_codec::h1::{parse_response_head, Url};
use kinetio_http_codec::ws::base64_encode;

use crate::client::{fill, ClientError};
use crate::io::Io;

/// Largest answer to `CONNECT` accepted.
const MAX_HEAD: usize = 16 * 1024;

/// An HTTP proxy: its address, and the credentials it wants, if any.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    host: String,
    port: u16,
    authorization: Option<String>,
}

/// Leaves the credentials out.
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// The proxy at `http://[user:password@]host[:port]`, where `http://`
    /// may be left out and the user and password may be percent-encoded.
    /// A path is ignored. `None` if it is not that; a proxy that is
    /// itself reached over TLS or SOCKS is not supported.
    #[must_use]
    pub fn parse(url: &str) -> Option<Proxy> {
        let rest = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            Some(_) => return None,
            None => url,
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        let (user, address) = match authority.rsplit_once('@') {
            Some((user, address)) => (Some(user), address),
            None => (None, authority),
        };
        let whole = format!("http://{address}/");
        let parts = Url::parse(&whole)?;
        Some(Proxy {
            host: parts.host.to_ascii_lowercase(),
            port: parts.port,
            authorization: user.map(basic),
        })
    }

    /// The proxy's host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The proxy's port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The value for a `proxy-authorization` header, if the proxy's URL
    /// had credentials. Only the proxy may see it: it goes with a plain
    /// `http` request given to the proxy, never into a tunnel.
    #[must_use]
    pub fn authorization(&self) -> Option<&str> {
        self.authorization.as_deref()
    }

    /// Ask the proxy, connected to by `io`, for a tunnel to `host`.
    pub(crate) async fn tunnel(&self, io: &Io, host: &str, port: u16) -> Result<(), ClientError> {
        let to = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut request = format!("CONNECT {to} HTTP/1.1\r\nhost: {to}\r\n");
        if let Some(value) = &self.authorization {
            request.push_str("proxy-authorization: ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        let (written, _) = io.write_all(request.into_bytes()).await;
        written.map_err(ClientError::Io)?;
        let mut buf = Vec::new();
        loop {
            // A tunnel's answer has no body, like one to `HEAD`.
            match parse_response_head(&buf, MAX_HEAD, true, |_, _| {}) {
                Ok(Some(head)) if head.status.as_u16() < 200 && head.status.as_u16() != 101 => {
                    buf.drain(..head.head_len);
                }
                Ok(Some(head)) if (200..300).contains(&head.status.as_u16()) => {
                    // The server speaks only when spoken to; bytes here
                    // are not its.
                    return if head.head_len == buf.len() {
                        Ok(())
                    } else {
                        Err(ClientError::InvalidResponse)
                    };
                }
                Ok(Some(head)) => return Err(ClientError::Proxy(head.status)),
                Ok(None) => fill(io, &mut buf).await.map_err(ClientError::Io)?,
                Err(_) => return Err(ClientError::InvalidResponse),
            }
        }
    }
}

/// `user:password`, percent-decoded, as basic credentials.
fn basic(user: &str) -> String {
    let mut plain = Vec::with_capacity(user.len() + 1);
    let mut rest = user.as_bytes();
    while let Some((&b, after)) = rest.split_first() {
        let escaped = match after {
            [high, low, ..] if b == b'%' => hex(*high).zip(hex(*low)),
            _ => None,
        };
        if let Some((high, low)) = escaped {
            plain.push(high << 4 | low);
            rest = after.get(2..).unwrap_or(&[]);
        } else {
            plain.push(b);
            rest = after;
        }
    }
    if !plain.contains(&b':') {
        plain.push(b':');
    }
    let mut value = b"Basic ".to_vec();
    base64_encode(&mut value, &plain);
    value.into_iter().map(char::from).collect()
}

fn hex(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// Which proxy, if any, each server is reached through.
///
/// This machine itself (`localhost` and the loopback addresses) is always
/// reached directly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proxies {
    http: Option<Proxy>,
    https: Option<Proxy>,
    /// Lowercase entries of a `NO_PROXY` list.
    except: Vec<String>,
}

impl Proxies {
    /// No proxy at all.
    #[must_use]
    pub fn none() -> Proxies {
        Proxies::default()
    }

    /// One proxy for `http` and `https` alike.
    #[must_use]
    pub fn all(proxy: Proxy) -> Proxies {
        Proxies {
            http: Some(proxy.clone()),
            https: Some(proxy),
            except: Vec::new(),
        }
    }

    /// What the environment says: `HTTP_PROXY` for `http` URLs,
    /// `HTTPS_PROXY` for `https` ones, and `NO_PROXY` for the exceptions
    /// (see [`Proxies::except`]), each also in lower case, which wins.
    ///
    /// Where `REQUEST_METHOD` is set, as in a CGI program, the variable
    /// `HTTP_PROXY` is really a `Proxy` header of the caller's, and is
    /// ignored.
    ///
    /// # Errors
    /// The name of a variable that is not a proxy [`Proxy::parse`]
    /// takes, rather than going direct unnoticed.
    pub fn from_env() -> Result<Proxies, &'static str> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let proxy = |lower: &str, upper: &'static str| {
            let value = var(lower).or_else(|| {
                let cgi = upper == "HTTP_PROXY" && var("REQUEST_METHOD").is_some();
                (!cgi).then(|| var(upper)).flatten()
            });
            value
                .map(|value| Proxy::parse(&value).ok_or(upper))
                .transpose()
        };
        let proxies = Proxies {
            http: proxy("http_proxy", "HTTP_PROXY")?,
            https: proxy("https_proxy", "HTTPS_PROXY")?,
            except: Vec::new(),
        };
        let list = var("no_proxy").or_else(|| var("NO_PROXY"));
        Ok(proxies.except(&list.unwrap_or_default()))
    }

    /// Reach the servers in `list` directly. It has the form of
    /// `NO_PROXY`, entries apart by commas: a domain, which covers its
    /// subdomains; `.domain` or `*.domain`, its subdomains alone; an
    /// address; a range of addresses such as `10.0.0.0/8`; any of the
    /// first three with a port; or `*` for every server.
    #[must_use]
    pub fn except(mut self, list: &str) -> Proxies {
        let entries = list.split(',').map(str::trim).filter(|e| !e.is_empty());
        self.except.extend(entries.map(str::to_ascii_lowercase));
        self
    }

    /// The proxy for a server, or `None` if it is reached directly.
    /// `secure` says whether the URL is `https`.
    #[must_use]
    pub fn proxy_for(&self, secure: bool, host: &str, port: u16) -> Option<&Proxy> {
        let proxy = if secure { &self.https } else { &self.http };
        let proxy = proxy.as_ref()?;
        let ip: Option<IpAddr> = host.parse().ok();
        let host = host.to_ascii_lowercase();
        let direct = host == "localhost"
            || ip.is_some_and(|ip| ip.is_loopback())
            || self.except.iter().any(|e| covers(e, &host, ip, port));
        (!direct).then_some(proxy)
    }
}

/// Whether a `NO_PROXY` entry covers a server.
fn covers(entry: &str, host: &str, ip: Option<IpAddr>, port: u16) -> bool {
    if entry == "*" {
        return true;
    }
    if let Some((net, bits)) = entry.split_once('/') {
        return ip.is_some_and(|ip| within(ip, net, bits).unwrap_or(false));
    }
    // An IPv6 address has colons of its own, and brackets if a port follows.
    let (name, only) = match entry.rsplit_once(':') {
        _ if entry.parse::<Ipv6Addr>().is_ok() => (entry, None),
        Some((name, only)) => match only.parse::<u16>() {
            Ok(only) => (name, Some(only)),
            Err(_) => return false,
        },
        None => (entry, None),
    };
    if only.is_some_and(|only| only != port) {
        return false;
    }
    let bare = name.strip_prefix('[').and_then(|n| n.strip_suffix(']'));
    let name = bare.unwrap_or(name);
    if let Some(ip) = ip {
        return name.parse() == Ok(ip);
    }
    let subdomain = |domain: &str| {
        let front = host.strip_suffix(domain);
        !domain.is_empty() && front.is_some_and(|front| front.ends_with('.'))
    };
    let below = name.strip_prefix('*').unwrap_or(name);
    match below.strip_prefix('.') {
        Some(domain) => subdomain(domain),
        None => host == name || subdomain(name),
    }
}

/// Whether `ip` has the first `bits` bits of `net`.
fn within(ip: IpAddr, net: &str, bits: &str) -> Option<bool> {
    let bits: u32 = bits.parse().ok()?;
    let (a, b, width) = match (ip, net.parse().ok()?) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a).into(), u32::from(b).into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128u32),
        _ => return None,
    };
    let rest = width.checked_sub(bits)?;
    Some((a ^ b).checked_shr(rest).unwrap_or(0) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies_have_an_address_and_credentials() {
        for (url, host, port, authorization) in [
            ("http://proxy", "proxy", 80, None),
            ("Proxy.example:3128", "proxy.example", 3128, None),
            ("HTTP://[::1]:8080/x?y", "::1", 8080, None),
            // aladdin:open sesame, then us@er:p%zz and a lone name
            (
                "http://aladdin:open%20sesame@p:1",
                "p",
                1,
                Some("Basic YWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
            ),
            ("us%40er:p%zz@p", "p", 80, Some("Basic dXNAZXI6cCV6eg==")),
            ("me@p", "p", 80, Some("Basic bWU6")),
        ] {
            let proxy = Proxy::parse(url).unwrap();
            assert_eq!((proxy.host(), proxy.port()), (host, port), "{url}");
            assert_eq!(proxy.authorization(), authorization, "{url}");
            assert!(!format!("{proxy:?}").contains("Basic"));
        }
        for url in [
            "",
            "http://",
            "https://p",
            "socks5://p",
            "p:x",
            "p:99999",
            "a b",
            "p\r\nx: y",
        ] {
            assert_eq!(Proxy::parse(url), None, "{url:?}");
        }
    }

    #[test]
    fn exceptions_are_reached_directly() {
        let all = Proxies::all(Proxy::parse("p").unwrap());
        for (list, host, port, direct) in [
            ("", "a.com", 80, false),
            ("", "LOCALHOST", 80, true),
            ("", "127.8.8.8", 80, true),
            ("", "::1", 80, true),
            ("*", "a.com", 80, true),
            ("b.com, A.com", "x.a.COM", 80, true),
            ("a.com", "a.com", 80, true),
            ("a.com", "ba.com", 80, false),
            (".a.com", "a.com", 80, false),
            (".a.com", "x.a.com", 80, true),
            ("*.a.com", "x.y.a.com", 80, true),
            ("a.com:443", "a.com", 80, false),
            ("a.com:443", "a.com", 443, true),
            ("a.com:x", "a.com", 80, false),
            (".,,*.,:", "a.com", 80, false),
            ("10.0.0.0/8", "10.1.2.3", 80, true),
            ("10.0.0.0/8", "11.1.2.3", 80, false),
            ("10.0.0.0/33", "10.1.2.3", 80, false),
            ("0.0.0.0/0", "11.1.2.3", 80, true),
            ("::/0", "11.1.2.3", 80, false),
            ("10.0.0.0/8", "a.com", 80, false),
            ("1.1.2.3", "1.1.2.3", 80, true),
            ("2.3", "1.1.2.3", 80, false),
            ("fd00::/8", "fd12::1", 80, true),
            ("fd12::1", "fd12:0::1", 80, true),
            ("[fd12::1]:81", "fd12::1", 80, false),
            ("[fd12::1]:80", "fd12::1", 80, true),
        ] {
            let proxies = all.clone().except(list);
            let found = proxies.proxy_for(false, host, port);
            assert_eq!(found.is_none(), direct, "{list:?} {host}:{port}");
        }
        let one = Proxies {
            https: None,
            ..all.clone()
        };
        assert!(one.proxy_for(true, "a.com", 443).is_none());
        assert!(one.proxy_for(false, "a.com", 80).is_some());
        assert!(Proxies::none().proxy_for(false, "a.com", 80).is_none());
    }
}
