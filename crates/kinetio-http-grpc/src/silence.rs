//! A limit on how long a stream that is being read may bring nothing.

use std::future::Future;
use std::pin::pin;
use std::time::{Duration, Instant};

use kinetio_http_io::time::timeout;

use crate::Status;

/// As good as no limit: a clock that counts much further could overflow.
pub(crate) const FOREVER: Duration = Duration::from_secs(1 << 32);

/// How long bytes may take to get from the socket to whoever reads the
/// stream.
const HANDOVER: Duration = Duration::from_millis(10);

/// How long a stream has brought nothing while it was being read.
///
/// Only the time spent waiting counts. While nobody reads, the other side
/// may itself be waiting for an answer.
#[derive(Debug)]
pub(crate) struct Silence {
    limit: Option<Duration>,
    /// Since the last bytes, over all waits: one that is given up, as in a
    /// loop that also waits for something else, does not start the time
    /// anew.
    waited: Duration,
}

impl Silence {
    pub(crate) fn new(limit: Option<Duration>) -> Silence {
        Silence {
            limit: limit.map(|limit| limit.min(FOREVER)),
            waited: Duration::ZERO,
        }
    }

    /// Wait for `read`, which ends when there are bytes. Without a limit
    /// that is all this does.
    ///
    /// # Errors
    /// `DEADLINE_EXCEEDED` once the stream has been silent for too long.
    pub(crate) async fn until<T>(&mut self, read: impl Future<Output = T>) -> Result<T, Status> {
        let Some(limit) = self.limit else {
            return Ok(read.await);
        };
        let mut read = pin!(read);
        // The limit may have passed because this core was held up itself.
        // Then the bytes can be here already and only have to be handed
        // over, for which there is a little more time.
        for most in [limit, limit + HANDOVER] {
            let left = most.saturating_sub(self.waited);
            let wait = Wait {
                start: Instant::now(),
                left,
                waited: &mut self.waited,
            };
            let heard = timeout(left, read.as_mut()).await;
            drop(wait);
            if let Ok(heard) = heard {
                self.waited = Duration::ZERO;
                return Ok(heard);
            }
        }
        Err(Status::deadline_exceeded(format!(
            "nothing arrived for {limit:?}"
        )))
    }
}

/// A wait, whose time is added to `waited` however it ends, but never more
/// than there was left.
struct Wait<'a> {
    start: Instant,
    left: Duration,
    waited: &'a mut Duration,
}

impl Drop for Wait<'_> {
    fn drop(&mut self) {
        *self.waited += self.start.elapsed().min(self.left);
    }
}
