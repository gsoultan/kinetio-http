//! Reusable storage for type-erased handler futures.
//!
//! Calling a handler through `dyn` needs somewhere to put its future. Boxing
//! it would allocate on every request; a [`FutureSlot`] keeps one allocation
//! and reuses it for every future that fits, so dispatch allocates nothing
//! after warmup.
//!
//! This is the only module in the crate that uses `unsafe`.

#![allow(unsafe_code)]

use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::ptr::NonNull;
use std::task::{Context, Poll};

use kinetio_http_core::Response;

/// A heap block that holds one future at a time.
pub(crate) struct FutureSlot {
    ptr: NonNull<u8>,
    /// Layout of the block at `ptr`; size 0 means nothing is allocated.
    layout: Layout,
}

impl FutureSlot {
    pub(crate) const fn new() -> FutureSlot {
        FutureSlot {
            ptr: NonNull::dangling(),
            layout: Layout::new::<()>(),
        }
    }

    /// Move `fut` into the slot and return a handle that polls it and drops
    /// it. The slot stays mutably borrowed for as long as the handle lives,
    /// so it cannot be reused while a future is inside.
    pub(crate) fn put<'a, F>(&'a mut self, fut: F) -> SlotFuture<'a>
    where
        F: Future<Output = Response> + 'a,
    {
        let need = Layout::new::<F>();
        let typed: NonNull<F> = if need.size() == 0 {
            NonNull::dangling()
        } else {
            if need.size() > self.layout.size() || need.align() > self.layout.align() {
                self.grow(need);
            }
            self.ptr.cast()
        };
        // SAFETY: `typed` is valid for writes of `F`: it is either a
        // well-aligned dangling pointer for a zero-sized `F`, or the start of
        // a live block at least `need.size()` bytes long and aligned to at
        // least `need.align()` (ensured by `grow`). No other future lives in
        // the block: a previous `SlotFuture` borrowed `self` mutably and has
        // been dropped (or leaked, which only leaks its future).
        unsafe { typed.as_ptr().write(fut) };
        let erased: NonNull<dyn Future<Output = Response> + 'a> = typed;
        SlotFuture {
            fut: erased,
            _slot: PhantomData,
        }
    }

    fn grow(&mut self, need: Layout) {
        self.release();
        // SAFETY: `need.size()` is non-zero; the caller checked.
        let ptr = unsafe { alloc(need) };
        match NonNull::new(ptr) {
            Some(ptr) => {
                self.ptr = ptr;
                self.layout = need;
            }
            None => handle_alloc_error(need),
        }
    }

    fn release(&mut self) {
        if self.layout.size() != 0 {
            // SAFETY: `ptr` was returned by `alloc(self.layout)` and has not
            // been freed; the layout is reset below so it is freed once.
            unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
            self.layout = Layout::new::<()>();
            self.ptr = NonNull::dangling();
        }
    }
}

impl Drop for FutureSlot {
    fn drop(&mut self) {
        self.release();
    }
}

/// A future stored in a [`FutureSlot`]. Dropping it drops the future.
pub(crate) struct SlotFuture<'a> {
    fut: NonNull<dyn Future<Output = Response> + 'a>,
    _slot: PhantomData<&'a mut FutureSlot>,
}

impl Future for SlotFuture<'_> {
    type Output = Response;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Response> {
        // SAFETY: `fut` points to a live future, exclusively owned by this
        // handle. It is pinned: it sits in a heap block that is neither
        // moved nor reused before this handle drops it in place.
        let fut = unsafe { Pin::new_unchecked(&mut *self.fut.as_ptr()) };
        fut.poll(cx)
    }
}

impl Drop for SlotFuture<'_> {
    fn drop(&mut self) {
        // SAFETY: the future was written by `FutureSlot::put`, is still
        // live, and is dropped exactly once, here.
        unsafe { self.fut.as_ptr().drop_in_place() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinetio_http_core::StatusCode;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::task::Waker;

    struct NotifyDrop(Rc<Cell<u32>>);
    impl Drop for NotifyDrop {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn poll_once(fut: &mut SlotFuture<'_>) -> Poll<Response> {
        Pin::new(fut).poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn reuses_block_and_drops_futures() {
        let drops = Rc::new(Cell::new(0));
        let mut slot = FutureSlot::new();

        let guard = NotifyDrop(drops.clone());
        let mut fut = slot.put(async move {
            let _guard = guard;
            Response::new(StatusCode::OK)
        });
        assert!(matches!(poll_once(&mut fut), Poll::Ready(r) if r.status_code() == StatusCode::OK));
        drop(fut);
        assert_eq!(drops.get(), 1);

        // A future dropped before completion still runs its destructors,
        // and a second future of the same type reuses the block.
        let pending = |guard: NotifyDrop| async move {
            let _guard = guard;
            std::future::pending::<()>().await;
            Response::new(StatusCode::OK)
        };
        drop(slot.put(pending(NotifyDrop(drops.clone()))));
        assert_eq!(drops.get(), 2);
        let block = slot.ptr;
        let mut fut = slot.put(pending(NotifyDrop(drops.clone())));
        assert!(poll_once(&mut fut).is_pending());
        drop(fut);
        assert_eq!(drops.get(), 3);
        assert_eq!(slot.ptr, block);

        // A larger future makes the slot grow.
        let big = [7u8; 4096];
        let mut fut = slot.put(async move {
            std::future::ready(()).await;
            Response::new(StatusCode::from_u16(200 + u16::from(big[4095])).unwrap())
        });
        assert!(matches!(poll_once(&mut fut), Poll::Ready(r) if r.status_code().as_u16() == 207));
        drop(fut);
        assert!(slot.layout.size() >= 4096);

        // Zero-sized futures need no block.
        let mut empty = FutureSlot::new();
        let mut fut = empty.put(std::future::ready(Response::new(StatusCode::OK)));
        let _ = poll_once(&mut fut);
        drop(fut);
    }
}
