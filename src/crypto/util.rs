// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

#[inline(never)]
pub fn fixed_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        false
    } else {
        lhs.iter().zip(rhs.iter()).fold(0, |z, (x, y)| z | (x ^ y)) == 0
    }
}

// Best effort: copies made by the compiler aren't reached, and wiping small locals can create new ones.
pub fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

pub(crate) struct Zeroizing(pub(crate) Vec<u8>);

impl From<String> for Zeroizing {
    fn from(s: String) -> Self {
        Zeroizing(s.into_bytes())
    }
}

impl Drop for Zeroizing {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}
