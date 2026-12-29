//! Limits on how many connections a server has open.
//!
//! Every connection takes memory and a file descriptor, whoever opened it
//! and whether or not it ever sends a request. The timeouts in
//! [`Config`](crate::Config) end one that does nothing, but not before
//! somebody has opened many more.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Addresses are counted in this many tables, so that cores that accept at
/// the same time rarely wait for each other.
const SHARDS: usize = 16;

/// The most connections a server has open at once, in all and from one
/// address. One more is closed as soon as it is accepted, before a TLS
/// handshake. Give it to a server with
/// [`Server::limit_connections`](crate::Server::limit_connections), or with
/// [`CoreServer::limit_connections`](crate::CoreServer::limit_connections)
/// to the servers of all cores.
///
/// Clones count together, and so do all servers that are given one. It is
/// usable from any thread.
///
/// ```
/// # use kinetio_http_io::{ConnectionLimit, Server};
/// # fn main() -> std::io::Result<()> {
/// let limit = ConnectionLimit::new(1000).per_address(100);
/// let server = Server::bind("127.0.0.1:0")?.limit_connections(&limit);
/// // While it runs:
/// println!("{} open, {} refused", limit.open(), limit.refused());
/// # drop(server);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ConnectionLimit {
    most: usize,
    each: usize,
    /// Whether connections from this host itself count for their address.
    local: bool,
    counts: Arc<Counts>,
    tell: Option<Arc<dyn Fn(RefusedConnection) + Send + Sync>>,
}

/// A connection that a [`ConnectionLimit`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefusedConnection {
    /// Where it came from. `None` if it came over a Unix socket.
    pub peer: Option<SocketAddr>,
    /// Whether there were as many as there may be in all, so that anybody
    /// would have been refused. If not, its address had as many as one may
    /// have.
    pub full: bool,
}

struct Counts {
    tcp: Table,
    /// Apart, since anybody can send a datagram that claims to be from
    /// somebody else, and must not be able to use up what TCP has.
    #[cfg(feature = "http3")]
    udp: Table,
}

struct Table {
    open: AtomicUsize,
    refused: AtomicU64,
    /// How many of them each address has. None are there that have none.
    from: [Mutex<HashMap<IpAddr, usize>>; SHARDS],
    hasher: RandomState,
}

/// What a connection came over.
#[derive(Clone, Copy)]
pub(crate) enum Over {
    Tcp,
    #[cfg(feature = "http3")]
    Udp,
}

/// A connection that is counted, until this is dropped.
pub(crate) struct Place {
    counts: Arc<Counts>,
    over: Over,
    from: Option<IpAddr>,
}

impl fmt::Debug for ConnectionLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionLimit")
            .field("most", &self.most)
            .field("each", &self.each)
            .field("open", &self.open())
            .field("refused", &self.refused())
            .finish_non_exhaustive()
    }
}

impl ConnectionLimit {
    /// At most `most` connections in all, and as many from each address.
    ///
    /// Keep it well below the number of files the process may have open,
    /// since each connection is one of them. HTTP/3 connections are counted
    /// apart from the others, with the same limits.
    #[must_use]
    pub fn new(most: usize) -> ConnectionLimit {
        ConnectionLimit {
            most,
            each: usize::MAX,
            local: true,
            counts: Arc::new(Counts {
                tcp: Table::new(),
                #[cfg(feature = "http3")]
                udp: Table::new(),
            }),
            tell: None,
        }
    }

    /// At most `each` connections from one address. In IPv6 that is a /64,
    /// which is what one host is commonly given. No limit by default.
    ///
    /// All clients behind one proxy or one NAT have the same address.
    /// Connections to a Unix socket have none, and only count in all.
    #[must_use]
    pub fn per_address(mut self, each: usize) -> ConnectionLimit {
        self.each = each;
        self
    }

    /// Do not count connections from this host itself for their address, but
    /// only in all: for a server behind a proxy on the same host, which
    /// speaks for everybody.
    #[must_use]
    pub fn except_loopback(mut self) -> ConnectionLimit {
        self.local = false;
        self
    }

    /// Call `tell` for each connection that is refused, for a log or an
    /// alert. It runs on the core that refused it and holds up everything
    /// there, so it should do no more than take a note: whoever is refused
    /// may well try again thousands of times each second.
    #[must_use]
    pub fn on_refused(
        mut self,
        tell: impl Fn(RefusedConnection) + Send + Sync + 'static,
    ) -> ConnectionLimit {
        self.tell = Some(Arc::new(tell));
        self
    }

    /// How many connections are open now.
    #[must_use]
    pub fn open(&self) -> usize {
        self.counts.sum(|t| t.open.load(Ordering::Relaxed))
    }

    /// How many connections were refused since this was made.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.counts.sum(|t| t.refused.load(Ordering::Relaxed))
    }

    /// A place for a connection from `peer`, or `None` if there is none.
    pub(crate) fn admit(&self, peer: Option<SocketAddr>, over: Over) -> Option<Place> {
        let table = self.counts.of(over);
        let from = peer
            .map(|peer| peer.ip().to_canonical())
            .filter(|ip| self.each < usize::MAX && (self.local || !ip.is_loopback()))
            .map(host);
        let full = match table.admit(self.most, self.each, from) {
            Ok(()) => {
                return Some(Place {
                    counts: self.counts.clone(),
                    over,
                    from,
                })
            }
            Err(full) => full,
        };
        table.refused.fetch_add(1, Ordering::Relaxed);
        if let Some(tell) = &self.tell {
            tell(RefusedConnection { peer, full });
        }
        None
    }
}

impl Counts {
    fn of(&self, over: Over) -> &Table {
        match over {
            Over::Tcp => &self.tcp,
            #[cfg(feature = "http3")]
            Over::Udp => &self.udp,
        }
    }

    fn sum<T: std::iter::Sum>(&self, count: impl Fn(&Table) -> T) -> T {
        #[cfg(feature = "http3")]
        let all = [&self.tcp, &self.udp];
        #[cfg(not(feature = "http3"))]
        let all = [&self.tcp];
        all.into_iter().map(count).sum()
    }
}

impl Table {
    fn new() -> Table {
        Table {
            open: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            from: std::array::from_fn(|_| Mutex::default()),
            hasher: RandomState::new(),
        }
    }

    /// The part of the table that `ip` is in.
    fn addresses(&self, ip: IpAddr) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        let [first, rest @ ..] = &self.from;
        let part = self.hasher.hash_one(ip) % SHARDS as u64;
        let part = usize::try_from(part).unwrap_or(0);
        let part = part.checked_sub(1).and_then(|n| rest.get(n));
        let part = part.unwrap_or(first).lock();
        part.unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts one more. If it cannot, it says whether that is so for all.
    fn admit(&self, most: usize, each: usize, from: Option<IpAddr>) -> Result<(), bool> {
        // Never above `most`, not even for a moment, or cores that are
        // refused at the same time could keep each other out.
        let mut open = self.open.load(Ordering::Relaxed);
        loop {
            if open >= most {
                return Err(true);
            }
            let (set, get) = (Ordering::Relaxed, Ordering::Relaxed);
            match self.open.compare_exchange_weak(open, open + 1, set, get) {
                Ok(_) => break,
                Err(now) => open = now,
            }
        }
        let Some(ip) = from else { return Ok(()) };
        let mut all = self.addresses(ip);
        let open = all.get(&ip).copied().unwrap_or(0);
        if open >= each {
            drop(all);
            self.open.fetch_sub(1, Ordering::Relaxed);
            return Err(false);
        }
        all.insert(ip, open + 1);
        Ok(())
    }

    fn leave(&self, from: Option<IpAddr>) {
        if let Some(ip) = from {
            let mut all = self.addresses(ip);
            match all.get_mut(&ip) {
                Some(open) if *open > 1 => *open -= 1,
                _ => {
                    all.remove(&ip);
                }
            }
        }
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.counts.of(self.over).leave(self.from);
    }
}

/// What one host can have many addresses of: in IPv6 a /64.
fn host(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64)).into(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn from(ip: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip.parse().unwrap(), 1))
    }

    fn kept(limit: &ConnectionLimit) -> usize {
        let parts = limit.counts.tcp.from.iter();
        parts.map(|part| part.lock().unwrap().len()).sum()
    }

    #[test]
    fn each_address_has_so_many_and_all_together_have_no_more() {
        let limit = ConnectionLimit::new(5).per_address(2);
        let admit = |ip| limit.admit(from(ip), Over::Tcp);
        let a = [admit("192.0.2.1"), admit("192.0.2.1")];
        assert!(a.iter().all(Option::is_some));
        assert!(admit("192.0.2.1").is_none());
        // The same address, as a socket for both versions of IP gives it.
        assert!(admit("::ffff:192.0.2.1").is_none());
        let b = [admit("192.0.2.2"), admit("192.0.2.2"), admit("192.0.2.3")];
        assert!(b.iter().all(Option::is_some));
        assert_eq!((limit.open(), limit.refused()), (5, 2));
        assert!(admit("192.0.2.3").is_none(), "that is all");
        assert!(limit.admit(None, Over::Tcp).is_none());
        drop(b);
        // One that was refused did not take a place.
        assert!(admit("192.0.2.1").is_none());
        let [first, _second] = a;
        drop(first);
        assert!(admit("192.0.2.1").is_some());
        assert_eq!((limit.open(), limit.refused()), (1, 5));
    }

    #[test]
    fn who_is_refused_is_told_with_the_reason() {
        let told = Arc::new(Mutex::new(Vec::new()));
        let tell = told.clone();
        let limit = ConnectionLimit::new(2)
            .per_address(1)
            .on_refused(move |refused| tell.lock().unwrap().push((refused.peer, refused.full)));
        let limit = limit.clone();
        let (a, b, c) = (from("192.0.2.1"), from("2001:db8::7"), from("192.0.2.3"));
        let one = limit.admit(a, Over::Tcp).unwrap();
        assert!(limit.admit(a, Over::Tcp).is_none());
        let _two = limit.admit(b, Over::Tcp).unwrap();
        assert!(limit.admit(c, Over::Tcp).is_none());
        assert!(limit.admit(None, Over::Tcp).is_none());
        drop(one);
        assert!(limit.admit(b, Over::Tcp).is_none());
        let all = [(a, false), (c, true), (None, true), (b, false)];
        assert_eq!(*told.lock().unwrap(), all);
    }

    #[test]
    fn an_ipv6_network_is_one_address() {
        let limit = ConnectionLimit::new(100).per_address(1);
        let admit = |ip| limit.admit(from(ip), Over::Tcp);
        let _a = admit("2001:db8::1").unwrap();
        assert!(admit("2001:db8::ffff:2").is_none());
        assert!(admit("2001:db8:0:1::1").is_some());
    }

    #[test]
    fn who_is_on_this_host_counts_for_its_address_unless_told_otherwise() {
        let limit = ConnectionLimit::new(3).per_address(1);
        let _one = limit.admit(from("127.0.0.1"), Over::Tcp).unwrap();
        assert!(limit.admit(from("127.0.0.1"), Over::Tcp).is_none());
        let limit = limit.except_loopback();
        let admit = |ip| limit.admit(from(ip), Over::Tcp);
        let _two = (admit("::1").unwrap(), admit("::ffff:127.0.0.1").unwrap());
        assert!(admit("127.0.0.1").is_none(), "in all it does count");
        assert_eq!(limit.open(), 3);
    }

    #[test]
    fn an_address_that_left_takes_no_memory() {
        let limit = ConnectionLimit::new(10_000).per_address(10);
        let ip = |n: u32| Some(SocketAddr::new(IpAddr::from(n.to_be_bytes()), 1));
        let all: Vec<_> = (0..5_000)
            .flat_map(|n| [limit.admit(ip(n), Over::Tcp), limit.admit(ip(n), Over::Tcp)])
            .collect();
        assert!(all.iter().all(Option::is_some));
        assert_eq!((limit.open(), kept(&limit)), (10_000, 5_000));
        // All parts of the table are used.
        let parts = &limit.counts.tcp.from;
        assert!(parts.iter().all(|part| part.lock().unwrap().len() > 100));
        drop(all);
        assert_eq!((limit.open(), kept(&limit)), (0, 0));
        // Without a limit for each, none are kept to begin with.
        let limit = ConnectionLimit::new(10);
        let _one = limit.admit(ip(1), Over::Tcp).unwrap();
        assert_eq!((limit.open(), kept(&limit)), (1, 0));
    }

    /// Threads that open and close as fast as they can never have more
    /// than there may be, and leave nothing behind.
    #[test]
    fn many_cores_count_together() {
        let limit = ConnectionLimit::new(20).per_address(3);
        std::thread::scope(|threads| {
            for thread in 0..4_u8 {
                let limit = limit.clone();
                threads.spawn(move || {
                    let mut held = std::collections::VecDeque::new();
                    for n in 0..20_000_u32 {
                        let ip = IpAddr::from([192, 0, 2, (n % 10) as u8]);
                        held.extend(limit.admit(Some(SocketAddr::new(ip, 1)), Over::Tcp));
                        assert!(limit.open() <= 20, "{thread}");
                        if held.len() > 8 || n % 3 == 0 {
                            held.pop_front();
                        }
                    }
                });
            }
        });
        assert_eq!((limit.open(), kept(&limit)), (0, 0));
        assert!(limit.refused() > 0);
    }

    #[cfg(feature = "http3")]
    #[test]
    fn datagrams_use_up_nothing_of_tcp() {
        let limit = ConnectionLimit::new(1);
        let _udp = limit.admit(from("192.0.2.1"), Over::Udp).unwrap();
        assert!(limit.admit(from("192.0.2.2"), Over::Udp).is_none());
        let _tcp = limit.admit(from("192.0.2.2"), Over::Tcp).unwrap();
        assert_eq!((limit.open(), limit.refused()), (2, 1));
    }
}
