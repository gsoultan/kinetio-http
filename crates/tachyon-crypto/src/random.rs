//! Random bytes from the operating system.

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Read};

thread_local! {
    /// The kernel's generator, opened once per thread.
    static SOURCE: RefCell<Option<File>> = const { RefCell::new(None) };
}

/// Fill `out` with cryptographically secure random bytes.
///
/// # Errors
/// If the kernel's generator cannot be opened or read. Callers must not
/// proceed without the bytes.
pub fn fill(out: &mut [u8]) -> io::Result<()> {
    SOURCE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let file = match slot.as_mut() {
            Some(file) => file,
            None => slot.insert(File::open("/dev/urandom")?),
        };
        file.read_exact(out)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn fills() -> std::io::Result<()> {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        super::fill(&mut a)?;
        super::fill(&mut b)?;
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
        Ok(())
    }
}
