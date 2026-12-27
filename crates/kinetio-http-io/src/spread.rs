//! Spreads new connections over the cores where the kernel does not.
//!
//! With `SO_REUSEPORT`, Linux spreads a port's connections over the
//! listeners sharing it. macOS and FreeBSD only let them share: the listener
//! bound last gets every connection, and its core would serve them all. There
//! the core that accepts a connection passes it to one picked evenly from all,
//! once, before anything is read from it. From then on it belongs to that
//! core, as everywhere else.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};

use kinetio::net::TcpStream;
use kinetio::sync::mpsc::{channel, Receiver, Sender, TrySendError};

/// Whether listeners sharing a port each get a share of its connections.
const KERNEL_SPREADS: bool = !cfg!(any(target_os = "macos", target_os = "freebsd"));

/// 2^64 divided by the golden ratio, the step of [`Port::pick`].
const STEP: u64 = 0x9E37_79B9_7F4A_7C15;

/// Connections that may wait for a core to take them. Past this the core is
/// not keeping up, and the one that accepts keeps the connection.
const WAITING: usize = 128;

type Conn = (TcpStream, SocketAddr);

/// The channels between the cores of one server, one into each.
pub(crate) struct Spread {
    into: Arc<[Sender<Conn>]>,
    /// `None` once the core has taken its own.
    given: Vec<Mutex<Option<Receiver<Conn>>>>,
}

impl Spread {
    /// `None` where there is nothing to do: the kernel spreads connections
    /// itself, or there is only one core.
    pub(crate) fn new(cores: usize) -> Option<Spread> {
        (!KERNEL_SPREADS && cores > 1).then(|| Spread::between(cores))
    }

    fn between(cores: usize) -> Spread {
        let (into, given): (Vec<_>, Vec<_>) = (0..cores)
            .map(|_| {
                let (into, given) = channel(WAITING);
                (into, Mutex::new(Some(given)))
            })
            .unzip();
        Spread {
            into: into.into(),
            given,
        }
    }

    /// The end that belongs to `core`, once.
    pub(crate) fn port(&self, core: usize) -> Option<Port> {
        let given = self
            .given
            .get(core)?
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        Some(Port {
            core,
            turn: 0,
            into: self.into.clone(),
            given,
        })
    }
}

/// One core's end of a [`Spread`]. Dropping it makes the others keep what
/// they would have given to this core.
pub(crate) struct Port {
    core: usize,
    /// Where [`Port::pick`] is in its sequence.
    turn: u64,
    into: Arc<[Sender<Conn>]>,
    given: Receiver<Conn>,
}

impl Port {
    /// The core for the next connection. Every core gets the same share, to
    /// within a few connections, but not in a fixed rotation: clients that
    /// open connections in pairs, one of them short-lived, would then have
    /// all the lasting ones on every other core.
    fn pick(&mut self) -> usize {
        self.turn = self.turn.wrapping_add(STEP);
        // The top of `turn` as a fraction, times the number of cores.
        let cores = self.into.len() as u128;
        ((u128::from(self.turn) * cores) >> 64) as usize
    }

    /// Pass a connection this core accepted to the core picked for it.
    /// Returns it if that is this core, or one that cannot take it.
    pub(crate) fn give(&mut self, conn: Conn) -> Option<Conn> {
        let to = self.pick();
        if to == self.core {
            return Some(conn);
        }
        match self.into.get(to)?.try_send(conn) {
            Ok(()) => None,
            Err(TrySendError::Full(conn) | TrySendError::Closed(conn)) => Some(conn),
        }
    }

    /// The next connection another core gave to this one.
    pub(crate) fn poll_given(&mut self, cx: &mut Context<'_>) -> Poll<Conn> {
        match ready!(self.given.poll_recv(cx)) {
            Some(conn) => Poll::Ready(conn),
            // Not while `into` holds a sender.
            None => Poll::Pending,
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::io;

    use kinetio::net::TcpListener;

    async fn conn(listener: &TcpListener) -> io::Result<Conn> {
        let to = listener.local_addr()?;
        // The channels are what is under test, not which end travels.
        Ok((TcpStream::connect(to).await?, to))
    }

    #[test]
    fn cores_are_picked_evenly() {
        for cores in 1..=16 {
            let spread = Spread::between(cores);
            let Some(mut port) = spread.port(0) else {
                panic!("core 0 has a port");
            };
            assert!(spread.port(0).is_none(), "each port is taken once");
            // All connections, and only the second of every pair.
            for skip in [0, 1] {
                let mut picked = vec![0usize; cores];
                for _ in 0..cores * 100 {
                    for _ in 0..skip {
                        port.pick();
                    }
                    if let Some(count) = picked.get_mut(port.pick()) {
                        *count += 1;
                    }
                }
                assert_eq!(picked.iter().sum::<usize>(), cores * 100);
                assert!(
                    picked.iter().all(|n| (90..=110).contains(n)),
                    "skip {skip}: {picked:?}"
                );
            }
        }
    }

    #[test]
    fn a_connection_reaches_the_core_it_is_given_to() -> io::Result<()> {
        kinetio::Runtime::new()?.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let spread = Spread::between(2);
            let (Some(mut accepting), Some(mut other)) = (spread.port(0), spread.port(1)) else {
                panic!("both cores have a port");
            };
            let mut kept = 0;
            for _ in 0..10 {
                kept += usize::from(accepting.give(conn(&listener).await?).is_some());
            }
            let mut given = 0;
            while poll_fn(|cx| Poll::Ready(other.poll_given(cx).is_ready())).await {
                given += 1;
            }
            assert_eq!((kept, given), (5, 5));
            Ok(())
        })
    }

    #[test]
    fn a_core_that_cannot_take_connections_gets_none() -> io::Result<()> {
        kinetio::Runtime::new()?.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let spread = Spread::between(2);
            let (Some(mut accepting), Some(gone)) = (spread.port(0), spread.port(1)) else {
                return Ok(());
            };
            drop(gone);
            for _ in 0..4 {
                assert!(accepting.give(conn(&listener).await?).is_some());
            }
            Ok(())
        })
    }
}
