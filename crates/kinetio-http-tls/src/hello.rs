//! What a client says first, read before any settings are chosen for it.
//!
//! rustls reads the same message again once it is given the connection, and
//! refuses what is wrong with it. This reader only has to find the same
//! things in a message that rustls accepts, and [`Hello::parse`] refuses
//! whatever it cannot take apart.

use rustls::pki_types::DnsName;

/// The most bytes a client's first message may take. Browsers send about
/// 2 KiB; the largest part is a session ticket, which can hold a client's
/// certificates.
pub(crate) const MAX_HELLO: usize = 32 * 1024;

/// The message's type and length.
const HEADER: usize = 4;

const SERVER_NAME: u16 = 0;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const SUPPORTED_VERSIONS: u16 = 43;

/// The message is not one that a client starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// A client's first message (`ClientHello`): what it asks for and can do.
#[derive(Clone, Debug)]
pub struct Hello<'a> {
    version: u16,
    suites: &'a [u8],
    extensions: &'a [u8],
    server_name: Option<String>,
    is_quic: bool,
}

/// Takes a message apart from the front.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)?.try_into().ok().map(u16::from_be_bytes)
    }

    /// Bytes after their length in one byte.
    fn short(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n.into())
    }

    /// Bytes after their length in two bytes.
    fn long(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n.into())
    }
}

fn numbers(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    let mut input = Input(bytes);
    std::iter::from_fn(move || input.u16())
}

fn extensions(bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut input = Input(bytes);
    std::iter::from_fn(move || Some((input.u16()?, input.long()?)))
}

/// The name in a `server_name` extension. `None` for an address, which
/// rustls passes over as well.
fn server_name(mut list: Input<'_>) -> Option<Option<String>> {
    let mut names = Input(list.long()?);
    if names.u8()? != 0 {
        return None;
    }
    let name = names.long()?;
    if !names.0.is_empty() || !list.0.is_empty() {
        return None;
    }
    let name = std::str::from_utf8(name).ok()?;
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Some(None);
    }
    let name = DnsName::try_from(name).ok()?;
    Some(Some(name.to_lowercase_owned().as_ref().to_owned()))
}

impl<'a> Hello<'a> {
    /// The message at the start of `handshake`, which is what the client
    /// has sent so far without the framing of records or packets. `None`
    /// while it is incomplete.
    ///
    /// # Errors
    /// If it is something else, cannot be taken apart or is longer than
    /// 32 KiB.
    pub fn parse(handshake: &'a [u8], is_quic: bool) -> Result<Option<Hello<'a>>, Malformed> {
        let Some((&kind, rest)) = handshake.split_first() else {
            return Ok(None);
        };
        if kind != 1 {
            return Err(Malformed);
        }
        let Some(&[a, b, c]) = rest.first_chunk() else {
            return Ok(None);
        };
        let length = u32::from_be_bytes([0, a, b, c]) as usize;
        if length > MAX_HELLO - HEADER {
            return Err(Malformed);
        }
        match handshake.get(HEADER..HEADER + length) {
            None => Ok(None),
            Some(body) => Hello::read(Input(body), is_quic).map(Some).ok_or(Malformed),
        }
    }

    fn read(mut body: Input<'a>, is_quic: bool) -> Option<Hello<'a>> {
        let version = body.u16()?;
        let _random = body.take(32)?;
        let _session = body.short()?;
        let suites = body.long()?;
        let _compression = body.short()?;
        // The oldest clients send no extensions at all.
        let list = if body.0.is_empty() { &[] } else { body.long()? };
        if suites.len() % 2 != 0 || !body.0.is_empty() {
            return None;
        }
        let mut name = None;
        let mut input = Input(list);
        while !input.0.is_empty() {
            let (kind, data) = (input.u16()?, input.long()?);
            if kind == SERVER_NAME {
                // Of two names, another reader might take the other one.
                if name.is_some() {
                    return None;
                }
                name = Some(server_name(Input(data))?);
            }
        }
        Some(Hello {
            version,
            suites,
            extensions: list,
            server_name: name.flatten(),
            is_quic,
        })
    }

    /// The host name the client asks for (SNI), in lowercase.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The application protocols it offers with ALPN, such as `h2`, the
    /// one it likes most first.
    pub fn alpn(&self) -> impl Iterator<Item = &'a [u8]> {
        let list = self.extension(ALPN).and_then(|data| Input(data).long());
        let mut names = Input(list.unwrap_or_default());
        std::iter::from_fn(move || names.short())
    }

    /// The cipher suites it offers, in its order.
    pub fn cipher_suites(&self) -> impl Iterator<Item = u16> + 'a {
        numbers(self.suites)
    }

    /// The extensions it sends, by number and with their content, in its
    /// order.
    pub fn extensions(&self) -> impl Iterator<Item = (u16, &'a [u8])> {
        extensions(self.extensions)
    }

    /// The content of extension `number`, if the client sent it.
    #[must_use]
    pub fn extension(&self, number: u16) -> Option<&'a [u8]> {
        self.extensions()
            .find(|(n, _)| *n == number)
            .map(|(_, data)| data)
    }

    /// The signature schemes it can check, in its order.
    pub fn signature_schemes(&self) -> impl Iterator<Item = u16> + 'a {
        let list = self
            .extension(SIGNATURE_ALGORITHMS)
            .and_then(|data| Input(data).long());
        numbers(list.unwrap_or_default())
    }

    /// The TLS versions it speaks, in its order. A client that does not
    /// know TLS 1.3 may list none; see
    /// [`legacy_version`](Self::legacy_version).
    pub fn supported_versions(&self) -> impl Iterator<Item = u16> + 'a {
        let list = self
            .extension(SUPPORTED_VERSIONS)
            .and_then(|data| Input(data).short());
        numbers(list.unwrap_or_default())
    }

    /// The version at the start of the message: the client's highest, or
    /// `0x0303` (TLS 1.2) if that is above.
    #[must_use]
    pub fn legacy_version(&self) -> u16 {
        self.version
    }

    /// Whether it came over QUIC, for HTTP/3.
    #[must_use]
    pub fn is_quic(&self) -> bool {
        self.is_quic
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn long(data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(data);
        out
    }

    fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
        [kind.to_be_bytes().to_vec(), long(data)].concat()
    }

    fn sni(name: &str) -> Vec<u8> {
        let entry = [vec![0], long(name.as_bytes())].concat();
        extension(SERVER_NAME, &long(&entry))
    }

    fn hello(extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(0);
        body.extend(long(&[0x13, 0x01, 0xc0, 0x2f]));
        body.extend([1, 0]);
        body.extend(long(&extensions.concat()));
        let length = (body.len() as u32).to_be_bytes();
        [&[1], &length[1..], &body].concat()
    }

    #[test]
    fn a_hello_is_taken_apart() {
        let message = hello(&[
            sni("WWW.Example.com"),
            extension(ALPN, &long(b"\x02h2\x08http/1.1")),
            extension(SIGNATURE_ALGORITHMS, &long(&[4, 3, 8, 4])),
            extension(SUPPORTED_VERSIONS, &[4, 3, 4, 3, 3]),
            extension(0xfe0d, b"?"),
        ]);
        let hello = Hello::parse(&message, false).unwrap().unwrap();
        assert_eq!(hello.server_name(), Some("www.example.com"));
        assert_eq!(
            hello.alpn().collect::<Vec<_>>(),
            [&b"h2"[..], &b"http/1.1"[..]]
        );
        assert_eq!(hello.cipher_suites().collect::<Vec<_>>(), [0x1301, 0xc02f]);
        assert_eq!(
            hello.signature_schemes().collect::<Vec<_>>(),
            [0x0403, 0x0804]
        );
        assert_eq!(
            hello.supported_versions().collect::<Vec<_>>(),
            [0x0304, 0x0303]
        );
        assert_eq!(hello.legacy_version(), 0x0303);
        assert_eq!(
            hello.extensions().map(|(n, _)| n).collect::<Vec<_>>(),
            [0, 16, 13, 43, 0xfe0d]
        );
        assert_eq!(hello.extension(0xfe0d), Some(&b"?"[..]));
        assert!(!hello.is_quic());
    }

    #[test]
    fn every_part_of_a_hello_is_waited_for() {
        let message = hello(&[sni("a.test")]);
        for n in 0..message.len() {
            assert!(
                matches!(Hello::parse(&message[..n], false), Ok(None)),
                "{n}"
            );
        }
        // What follows it is for later.
        let more = [message, vec![9; 5]].concat();
        assert!(matches!(Hello::parse(&more, false), Ok(Some(_))));
    }

    #[test]
    fn what_cannot_be_told_apart_is_refused() {
        let two = hello(&[sni("a.test"), sni("b.test")]);
        let bad = hello(&[sni("a..test")]);
        let twice = [vec![0], long(b"a.test"), vec![0], long(b"b.test")].concat();
        let both = hello(&[extension(SERVER_NAME, &long(&twice))]);
        let mut cut = hello(&[sni("a.test")]);
        // The last extension claims more than there is.
        let at = cut.len() - sni("a.test").len() + 3;
        cut[at] += 1;
        for message in [two, bad, both, cut, vec![2, 0, 0, 0], vec![1, 1, 0, 0]] {
            assert!(Hello::parse(&message, false).is_err(), "{message:?}");
        }
    }

    #[test]
    fn an_address_is_no_name() {
        for address in ["192.0.2.1", "::1"] {
            let message = hello(&[sni(address)]);
            let hello = Hello::parse(&message, true).unwrap().unwrap();
            assert_eq!(hello.server_name(), None);
            assert!(hello.is_quic());
        }
    }
}
