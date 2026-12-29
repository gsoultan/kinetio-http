//! Sharing long requests out over the cores of a server.
//!
//! A connection stays on the core that accepted it, which is best for many
//! short requests. A few long ones can end up together on one core that way,
//! while others have nothing to do. So the cores of a server that share a
//! [`Balance`] count the streamed requests in progress on each, and a core
//! hands a connection on, before it starts such a request, to one with less
//! to do. Everything of the connection goes along, so that nothing is shared
//! afterwards.

use std::cell::Cell;
use std::fmt;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;

use crate::io::{Io, Parted};
use crate::limit::Place;
use crate::server::CoreState;

/// How long a connection stays where it was moved to. Moving takes about as
/// long as answering a short request, which would otherwise be all they do.
const STAY: Duration = Duration::from_millis(100);

/// How many other cores are asked how busy they are. Few are enough to find
/// one with less to do, and asking takes longer the more there are.
const ASKED: usize = 4;

/// How many requests a core can have before no more are given to it. That
/// many can wait at its door.
const MOST: usize = 256;

/// Lets the cores of a server give each other connections, so that long
/// requests do not pile up on some of them. Cloneable and usable from any
/// thread. Give it to a [`CoreServer`](crate::CoreServer) on every core, or
/// use [`Server::balance`](crate::Server::balance).
///
/// A connection moves only right before a request that the service takes as a
/// stream, only if another core has fewer of these in progress, and not more
/// than ten times per second. It must be plain HTTP/1.1, over TCP or a Unix
/// socket. On Windows, sockets cannot move, and this does nothing.
#[derive(Clone)]
pub struct Balance(Arc<[Core]>);

/// One core, as the others see it. Kept on cache lines of its own, since it
/// changes with every streamed request.
#[repr(align(128))]
struct Core {
    /// Streamed requests in progress, or on their way here.
    load: AtomicUsize,
    /// Whether it takes connections.
    open: AtomicBool,
    door: mpsc::Sender<Moved>,
    /// Until the core takes it.
    inbox: Mutex<Option<mpsc::Receiver<Moved>>>,
}

/// A connection on its way to another core, where it is counted already.
pub(crate) struct Moved {
    pub(crate) io: Parted,
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) place: Option<Place>,
    pub(crate) unread: Vec<u8>,
    pub(crate) out: Vec<u8>,
}

impl fmt::Debug for Balance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loads = self.0.iter().map(|core| core.load.load(Ordering::Relaxed));
        f.debug_list().entries(loads).finish()
    }
}

impl Balance {
    /// For a server on `cores` cores.
    #[must_use]
    pub fn new(cores: usize) -> Balance {
        let core = |_| {
            let (door, inbox) = mpsc::channel(MOST);
            Core {
                load: AtomicUsize::new(0),
                open: AtomicBool::new(false),
                door,
                inbox: Mutex::new(Some(inbox)),
            }
        };
        Balance((0..cores).map(core).collect())
    }

    /// The seat of `core`, from which it takes connections from now on.
    /// `None` if there is no such core, or its seat is taken.
    pub(crate) fn sit(&self, core: usize) -> Option<(Seat, mpsc::Receiver<Moved>)> {
        let own = self.0.get(core)?;
        let inbox = own
            .inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        own.open.store(true, Ordering::SeqCst);
        let seat = Seat {
            balance: self.clone(),
            core,
            next: Cell::new(core),
        };
        Some((seat, inbox))
    }
}

/// A core's place at a [`Balance`].
pub(crate) struct Seat {
    balance: Balance,
    core: usize,
    /// Where to start asking the next time.
    next: Cell<usize>,
}

impl Seat {
    fn load(&self) -> Option<&AtomicUsize> {
        self.balance.0.get(self.core).map(|own| &own.load)
    }

    /// Take no more connections. Those on their way are counted in
    /// [`Seat::is_idle`].
    pub(crate) fn close(&self) {
        if let Some(own) = self.balance.0.get(self.core) {
            own.open.store(false, Ordering::SeqCst);
        }
    }

    /// Whether no streamed request is in progress or on its way.
    pub(crate) fn is_idle(&self) -> bool {
        self.load()
            .is_none_or(|load| load.load(Ordering::SeqCst) == 0)
    }

    /// A core with less to do than this one, which has a request to start.
    /// The request is counted there from now on.
    fn find(&self) -> Option<usize> {
        let own = self.load()?.load(Ordering::Relaxed);
        if own == 0 {
            return None;
        }
        let cores = &self.balance.0;
        let mut best: Option<(usize, usize)> = None;
        let mut at = self.next.get();
        for _ in 0..cores.len().min(ASKED + 1) {
            at = if at + 1 < cores.len() { at + 1 } else { 0 };
            if at == self.core {
                continue;
            }
            let core = cores.get(at)?;
            let load = core.load.load(Ordering::Relaxed);
            let least = best.map_or(own.min(MOST), |(least, _)| least);
            if load < least && core.open.load(Ordering::Relaxed) {
                best = Some((load, at));
            }
        }
        self.next.set(at);
        let (_, to) = best?;
        let core = cores.get(to)?;
        // Counted first. A core that closes does it the other way around, so
        // that either it sees the count and waits, or it is seen to be closed.
        let load = core.load.fetch_add(1, Ordering::SeqCst);
        // Other cores may have been faster.
        if load >= own.min(MOST) || !core.open.load(Ordering::SeqCst) {
            core.load.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(to)
    }

    /// Hand a connection to the core that [`Seat::find`] found.
    fn give(&self, to: usize, moved: Moved) {
        if let Some(core) = self.balance.0.get(to) {
            // There is room for as many as can be counted.
            if core.door.try_send(moved).is_err() {
                core.load.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// A streamed request that is counted, until this is dropped.
pub(crate) struct Load(Rc<CoreState>);

impl Load {
    /// Count a request that starts on this core.
    pub(crate) fn new(state: &Rc<CoreState>) -> Load {
        if let Some(load) = state.seat.as_ref().and_then(Seat::load) {
            load.fetch_add(1, Ordering::Relaxed);
        }
        Load(state.clone())
    }

    /// For a request that came from another core, which has counted it.
    pub(crate) fn counted(state: &Rc<CoreState>) -> Load {
        Load(state.clone())
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        if let Some(load) = self.0.seat.as_ref().and_then(Seat::load) {
            load.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A connection that has to go to another core, which expects it: this must
/// not be dropped.
pub(crate) struct Move {
    to: usize,
    pub(crate) unread: Vec<u8>,
    pub(crate) out: Vec<u8>,
}

impl Move {
    /// Where the connection `io`, which came to this core at `since` if it was
    /// moved here, should be for a streamed request that starts `now`. `None`
    /// is here.
    pub(crate) fn find(
        state: &CoreState,
        io: &Io,
        since: Option<Instant>,
        now: Instant,
    ) -> Option<Move> {
        let seat = state.seat.as_ref()?;
        if !io.can_part() || since.is_some_and(|since| now.duration_since(since) < STAY) {
            return None;
        }
        seat.find().map(|to| Move {
            to,
            unread: Vec::new(),
            out: Vec::new(),
        })
    }

    /// Hand the connection on. No operation is in progress on it.
    pub(crate) fn go(
        self,
        state: &CoreState,
        io: Io,
        peer: Option<SocketAddr>,
        place: Option<Place>,
    ) {
        let (Some(seat), Some(io)) = (&state.seat, io.part()) else {
            return;
        };
        let Move { to, unread, out } = self;
        seat.give(
            to,
            Moved {
                io,
                peer,
                place,
                unread,
                out,
            },
        );
    }
}
