#![allow(
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    clippy::let_and_return,
    clippy::needless_lifetimes,
    clippy::cast_lossless,
    clippy::suspicious_arithmetic_impl,
    clippy::identity_op
)]
mod cryptoutil;
mod curve25519;
mod sha512;

pub mod blake2b;
pub mod ed25519;
pub mod slh_dsa;
pub mod util;
