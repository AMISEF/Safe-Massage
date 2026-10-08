// Modified for Safe Massage: checked packed-key API and host-provided entropy.
use crate::{fips202::*, packing::*, params::*, polyvec::*, sign::*};

/// Invalid input, invalid signature, or exhaustion of the signing nonce.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SignError {
    Input,
    Verify,
    NonceExhausted,
}

/// Derive a Dilithium3 keypair from exactly 32 uniformly random seed bytes.
pub fn keypair_from_seed(
    seed: &[u8; SEEDBYTES],
    public: &mut [u8; PUBLICKEYBYTES],
    secret: &mut [u8; SECRETKEYBYTES],
) {
    crypto_sign_keypair(public, secret, seed);
}

/// Sign with a canonical, internally consistent packed secret key.
pub fn sign(
    secret: &[u8; SECRETKEYBYTES],
    message: &[u8],
    signature: &mut [u8; SIGNBYTES],
) -> Result<(), SignError> {
    validate_secret(secret)?;
    crypto_sign_signature(signature, message, secret)
}

/// Verify an exactly sized detached signature and public key.
pub fn verify(signature: &[u8], message: &[u8], public: &[u8]) -> Result<(), SignError> {
    if signature.len() != SIGNBYTES || public.len() != PUBLICKEYBYTES {
        return Err(SignError::Input);
    }
    crypto_sign_verify(signature, message, public)
}

fn validate_secret(secret: &[u8; SECRETKEYBYTES]) -> Result<(), SignError> {
    // For mode3, eta=4 is represented by a nibble in 0..=8. Reject other
    // encodings before unpacking so arithmetic bounds remain valid.
    let small_coefficients_end = 3 * SEEDBYTES + (L + K) * POLYETA_PACKEDBYTES;
    let mut invalid = 0u8;
    for byte in &secret[3 * SEEDBYTES..small_coefficients_end] {
        invalid |= u8::from(byte & 15 > 8) | u8::from(byte >> 4 > 8);
    }
    if invalid != 0 {
        return Err(SignError::Input);
    }

    let mut rho = [0; SEEDBYTES];
    let mut tr = [0; SEEDBYTES];
    let mut key = [0; SEEDBYTES];
    let mut stored_t0 = Polyveck::default();
    let mut s1 = Polyvecl::default();
    let mut s2 = Polyveck::default();
    unpack_sk(
        &mut rho,
        &mut tr,
        &mut key,
        &mut stored_t0,
        &mut s1,
        &mut s2,
        secret,
    );

    // Check stored H(pk) and t0 against A*s1+s2. The independent nonce seed
    // K has no commitment and cannot be validated; storage integrity is needed.
    let mut matrix = [Polyvecl::default(); K];
    let mut t1 = Polyveck::default();
    let mut t0 = Polyveck::default();
    polyvec_matrix_expand(&mut matrix, &rho);
    polyvecl_ntt(&mut s1);
    polyvec_matrix_pointwise_montgomery(&mut t1, &matrix, &s1);
    polyveck_reduce(&mut t1);
    polyveck_invntt_tomont(&mut t1);
    polyveck_add(&mut t1, &s2);
    polyveck_caddq(&mut t1);
    polyveck_power2round(&mut t1, &mut t0);
    let mut public = [0; PUBLICKEYBYTES];
    pack_pk(&mut public, &rho, &t1);
    let mut computed_tr = [0; SEEDBYTES];
    shake256(&mut computed_tr, SEEDBYTES, &public, PUBLICKEYBYTES);
    let mut difference = 0i32;
    for (actual, stored) in computed_tr.iter().zip(tr) {
        difference |= i32::from(actual ^ stored);
    }
    for (actual, stored) in t0.vec.iter().zip(stored_t0.vec) {
        for (a, b) in actual.coeffs.iter().zip(stored.coeffs) {
            difference |= a ^ b;
        }
    }
    if difference != 0 {
        return Err(SignError::Input);
    }
    Ok(())
}
