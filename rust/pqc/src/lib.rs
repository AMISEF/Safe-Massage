//! Rust post-quantum primitives with a bounded WebAssembly ABI.
//!
//! The host supplies CSPRNG seeds, serializes each instance, copies the result,
//! clears all linear memory, and destroys the instance after every operation.
#![cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

use libcrux_ml_kem::{kyber768, mlkem768};
use safe_massage_dilithium as dilithium;

pub const KYBER_PUBLIC: usize = 1184;
pub const KYBER_PRIVATE: usize = 2400;
pub const KYBER_CIPHERTEXT: usize = 1088;
pub const DILITHIUM_PUBLIC: usize = dilithium::PUBLICKEYBYTES;
pub const DILITHIUM_PRIVATE: usize = dilithium::SECRETKEYBYTES;
pub const DILITHIUM_SIGNATURE: usize = dilithium::SIGNBYTES;
pub const MAX_MESSAGE: usize = 1 << 20;
pub const INPUT_CAPACITY: usize = MAX_MESSAGE + DILITHIUM_PUBLIC + DILITHIUM_SIGNATURE;
pub const OUTPUT_CAPACITY: usize = DILITHIUM_PUBLIC + DILITHIUM_PRIVATE;

/// Stable ABI status codes: 0 success, 1 invalid signature, 2 invalid parameters.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u32)]
pub enum Status {
    InvalidSignature = 1,
    InvalidParameters = 2,
}

/// Execute a single operation on checked, non-overlapping slices.
///
/// Returns the exact output length. Errors erase the caller's entire output
/// slice, including any partial signature produced before nonce exhaustion.
pub fn process(op: u32, input: &[u8], output: &mut [u8]) -> Result<usize, Status> {
    let result = process_inner(op, input, output);
    if result.is_err() {
        output.fill(0);
    }
    result
}

fn process_inner(op: u32, input: &[u8], output: &mut [u8]) -> Result<usize, Status> {
    if input.len() > INPUT_CAPACITY {
        return Err(Status::InvalidParameters);
    }
    match op {
        1 if input.len() == 64 && output.len() >= KYBER_PUBLIC + KYBER_PRIVATE => {
            let seed = input.try_into().map_err(|_| Status::InvalidParameters)?;
            let pair = kyber768::generate_key_pair(seed);
            output[..KYBER_PUBLIC].copy_from_slice(pair.pk());
            output[KYBER_PUBLIC..KYBER_PUBLIC + KYBER_PRIVATE].copy_from_slice(pair.sk());
            Ok(KYBER_PUBLIC + KYBER_PRIVATE)
        }
        2 if input.len() == KYBER_PUBLIC + 32 && output.len() >= KYBER_CIPHERTEXT + 32 => {
            let bytes: &[u8; KYBER_PUBLIC] = input[..KYBER_PUBLIC]
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            let public: mlkem768::MlKem768PublicKey = bytes.into();
            if !kyber768::validate_public_key(&public) {
                return Err(Status::InvalidParameters);
            }
            let seed = input[KYBER_PUBLIC..]
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            let (ciphertext, shared) = kyber768::encapsulate(&public, seed);
            output[..KYBER_CIPHERTEXT].copy_from_slice(ciphertext.as_slice());
            output[KYBER_CIPHERTEXT..KYBER_CIPHERTEXT + 32].copy_from_slice(&shared);
            Ok(KYBER_CIPHERTEXT + 32)
        }
        3 if input.len() == KYBER_PRIVATE + KYBER_CIPHERTEXT && output.len() >= 32 => {
            let bytes: &[u8; KYBER_PRIVATE] = input[..KYBER_PRIVATE]
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            // Reject noncanonical secret and embedded public polynomials before
            // libcrux reduces them modulo q. rho/hash/rejection bytes are free.
            if !canonical_kyber_coefficients(&bytes[..1152])
                || !canonical_kyber_coefficients(&bytes[1152..2304])
            {
                return Err(Status::InvalidParameters);
            }
            let secret: mlkem768::MlKem768PrivateKey = bytes.into();
            let ct: &[u8; KYBER_CIPHERTEXT] = input[KYBER_PRIVATE..]
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            let ciphertext: mlkem768::MlKem768Ciphertext = ct.into();
            if !kyber768::validate_private_key(&secret, &ciphertext) {
                return Err(Status::InvalidParameters);
            }
            // Exact-size invalid ciphertexts MUST produce the standard
            // implicit-rejection secret, without a distinguishable error.
            let shared = kyber768::decapsulate(&secret, &ciphertext);
            output[..32].copy_from_slice(&shared);
            Ok(32)
        }
        4 if input.len() == 32 && output.len() >= DILITHIUM_PUBLIC + DILITHIUM_PRIVATE => {
            let seed = input.try_into().map_err(|_| Status::InvalidParameters)?;
            let (public, rest) = output.split_at_mut(DILITHIUM_PUBLIC);
            let public = public.try_into().map_err(|_| Status::InvalidParameters)?;
            let secret = (&mut rest[..DILITHIUM_PRIVATE])
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            dilithium::keypair_from_seed(seed, public, secret);
            Ok(DILITHIUM_PUBLIC + DILITHIUM_PRIVATE)
        }
        5 if input.len() >= DILITHIUM_PRIVATE
            && input.len() - DILITHIUM_PRIVATE <= MAX_MESSAGE
            && output.len() >= DILITHIUM_SIGNATURE =>
        {
            let secret = input[..DILITHIUM_PRIVATE]
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            let signature = (&mut output[..DILITHIUM_SIGNATURE])
                .try_into()
                .map_err(|_| Status::InvalidParameters)?;
            dilithium::sign(secret, &input[DILITHIUM_PRIVATE..], signature)
                .map_err(|_| Status::InvalidParameters)?;
            Ok(DILITHIUM_SIGNATURE)
        }
        6 if input.len() >= DILITHIUM_PUBLIC + DILITHIUM_SIGNATURE
            && input.len() - DILITHIUM_PUBLIC - DILITHIUM_SIGNATURE <= MAX_MESSAGE =>
        {
            let public = &input[..DILITHIUM_PUBLIC];
            let signature = &input[DILITHIUM_PUBLIC..DILITHIUM_PUBLIC + DILITHIUM_SIGNATURE];
            let message = &input[DILITHIUM_PUBLIC + DILITHIUM_SIGNATURE..];
            dilithium::verify(signature, message, public).map_err(|_| Status::InvalidSignature)?;
            Ok(0)
        }
        _ => Err(Status::InvalidParameters),
    }
}

fn canonical_kyber_coefficients(bytes: &[u8]) -> bool {
    let mut invalid = 0u8;
    for chunk in bytes.chunks_exact(3) {
        let first = u16::from(chunk[0]) | (u16::from(chunk[1] & 15) << 8);
        let second = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        invalid |= u8::from(first >= 3329) | u8::from(second >= 3329);
    }
    invalid == 0
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

// This is the only unsafe boundary. A WebAssembly instance is single-threaded
// and the host must not invoke exports concurrently/reentrantly. These buffers
// occupy disjoint, fixed linear-memory regions and never grow or allocate.
#[cfg(target_arch = "wasm32")]
mod abi {
    use super::*;
    use core::{
        ptr,
        sync::atomic::{compiler_fence, Ordering},
    };

    static mut INPUT: [u8; INPUT_CAPACITY] = [0; INPUT_CAPACITY];
    static mut OUTPUT: [u8; OUTPUT_CAPACITY] = [0; OUTPUT_CAPACITY];
    static mut OUTPUT_LEN: u32 = 0;

    #[no_mangle]
    pub extern "C" fn pqc_abi_version() -> u32 {
        1
    }

    #[no_mangle]
    pub extern "C" fn pqc_input_ptr() -> u32 {
        ptr::addr_of_mut!(INPUT).cast::<u8>() as u32
    }

    #[no_mangle]
    pub extern "C" fn pqc_output_ptr() -> u32 {
        ptr::addr_of_mut!(OUTPUT).cast::<u8>() as u32
    }

    #[no_mangle]
    pub extern "C" fn pqc_input_capacity() -> u32 {
        INPUT_CAPACITY as u32
    }

    #[no_mangle]
    pub extern "C" fn pqc_output_capacity() -> u32 {
        OUTPUT_CAPACITY as u32
    }

    /// # Safety
    /// The host must serialize access to the instance and its linear memory.
    #[no_mangle]
    pub unsafe extern "C" fn pqc_output_len() -> u32 {
        unsafe { OUTPUT_LEN }
    }

    /// # Safety
    /// The host must serialize exports and stop writing input while this runs.
    #[no_mangle]
    pub unsafe extern "C" fn pqc_run(op: u32, input_len: u32) -> u32 {
        unsafe {
            OUTPUT_LEN = 0;
            erase(ptr::addr_of_mut!(OUTPUT).cast::<u8>(), OUTPUT_CAPACITY);
            if input_len as usize > INPUT_CAPACITY {
                return Status::InvalidParameters as u32;
            }
            let input =
                core::slice::from_raw_parts(ptr::addr_of!(INPUT).cast::<u8>(), input_len as usize);
            let output = core::slice::from_raw_parts_mut(
                ptr::addr_of_mut!(OUTPUT).cast::<u8>(),
                OUTPUT_CAPACITY,
            );
            match process(op, input, output) {
                Ok(len) => {
                    OUTPUT_LEN = len as u32;
                    0
                }
                Err(status) => {
                    erase(ptr::addr_of_mut!(OUTPUT).cast::<u8>(), OUTPUT_CAPACITY);
                    status as u32
                }
            }
        }
    }

    /// # Safety
    /// The host must serialize access; no export may use the buffers meanwhile.
    #[no_mangle]
    pub unsafe extern "C" fn pqc_clear() {
        unsafe {
            erase(ptr::addr_of_mut!(INPUT).cast::<u8>(), INPUT_CAPACITY);
            erase(ptr::addr_of_mut!(OUTPUT).cast::<u8>(), OUTPUT_CAPACITY);
            OUTPUT_LEN = 0;
        }
    }

    unsafe fn erase(start: *mut u8, len: usize) {
        for index in 0..len {
            unsafe {
                ptr::write_volatile(start.add(index), 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}
