// Modified for Safe Massage: no OS RNG, no unsafe code, checked API, fixed mode.
//! Deterministic Dilithium3 (NIST round 3), preserving CIRCL's packed format.
//!
//! Arithmetic derived from Argyle Software pqc_dilithium 0.2.0,
//! MIT OR Apache-2.0. Entropy comes from the host; signing validates packed keys.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(
    feature = "aes",
    feature = "mode2",
    feature = "mode5",
    feature = "random_signing"
))]
compile_error!("Safe Massage supports only deterministic SHAKE-based Dilithium3");

mod api;
mod fips202;
mod ntt;
mod packing;
mod params;
mod poly;
mod polyvec;
mod reduce;
mod rounding;
mod sign;
mod symmetric;

pub use api::{keypair_from_seed, sign, verify, SignError};
pub use params::{PUBLICKEYBYTES, SECRETKEYBYTES, SEEDBYTES, SIGNBYTES};
