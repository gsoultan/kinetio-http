/// The position of one header inside a message head: byte ranges of its name
/// and its value, relative to the start of the buffer the head was parsed
/// from.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct HeaderIndex {
    name_start: u32,
    name_end: u32,
    value_start: u32,
    value_end: u32,
}

impl HeaderIndex {
    /// Record a header's name and value ranges.
    #[must_use]
    pub const fn new(name: (u32, u32), value: (u32, u32)) -> HeaderIndex {
        HeaderIndex {
            name_start: name.0,
            name_end: name.1,
            value_start: value.0,
            value_end: value.1,
        }
    }
}

/// One request header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    /// The name as sent; compare case-insensitively.
    pub name: &'a str,
    /// The value with surrounding whitespace removed.
    pub value: &'a [u8],
}

/// The headers of a request: a borrowed view into the read buffer.
#[derive(Clone, Copy, Debug)]
pub struct Headers<'a> {
    buf: &'a [u8],
    index: &'a [HeaderIndex],
}

impl<'a> Headers<'a> {
    /// A view over `index`, whose ranges point into `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8], index: &'a [HeaderIndex]) -> Headers<'a> {
        Headers { buf, index }
    }

    /// No headers.
    #[must_use]
    pub const fn empty() -> Headers<'a> {
        Headers {
            buf: &[],
            index: &[],
        }
    }

    /// Number of header lines.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether there are no headers.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The first value of header `name` (case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    }

    /// The first value of header `name`, if it is valid UTF-8.
    #[must_use]
    pub fn get_str(&self, name: &str) -> Option<&'a str> {
        self.get(name).and_then(|v| std::str::from_utf8(v).ok())
    }

    /// Iterate over the headers in the order they were sent.
    #[must_use]
    pub fn iter(&self) -> HeaderIter<'a> {
        HeaderIter {
            buf: self.buf,
            index: self.index.iter(),
        }
    }
}

impl<'a> IntoIterator for Headers<'a> {
    type Item = Header<'a>;
    type IntoIter = HeaderIter<'a>;
    fn into_iter(self) -> HeaderIter<'a> {
        self.iter()
    }
}

/// Iterator over [`Headers`].
#[derive(Clone, Debug)]
pub struct HeaderIter<'a> {
    buf: &'a [u8],
    index: std::slice::Iter<'a, HeaderIndex>,
}

impl<'a> Iterator for HeaderIter<'a> {
    type Item = Header<'a>;

    fn next(&mut self) -> Option<Header<'a>> {
        // An index entry that does not fit the buffer cannot come from the
        // parser; it is skipped rather than trusted.
        loop {
            let i = self.index.next()?;
            let name = self.buf.get(i.name_start as usize..i.name_end as usize);
            let value = self.buf.get(i.value_start as usize..i.value_end as usize);
            if let (Some(name), Some(value)) = (name, value) {
                if let Ok(name) = std::str::from_utf8(name) {
                    return Some(Header { name, value });
                }
            }
        }
    }
}
