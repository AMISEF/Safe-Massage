use safemassage_pqc::*;

fn run(op: u32, input: &[u8]) -> Vec<u8> {
    let mut output = vec![0; OUTPUT_CAPACITY];
    let len = process(op, input, &mut output).unwrap();
    output.truncate(len);
    output
}

#[test]
fn kyber_roundtrip_and_implicit_rejection() {
    for value in [0, 1, 42, 255] {
        let pair = run(1, &[value; 64]);
        assert_eq!(pair.len(), KYBER_PUBLIC + KYBER_PRIVATE);
        let mut encaps_input = pair[..KYBER_PUBLIC].to_vec();
        encaps_input.extend_from_slice(&[value ^ 0x55; 32]);
        let encaps = run(2, &encaps_input);
        let mut decaps_input = pair[KYBER_PUBLIC..].to_vec();
        decaps_input.extend_from_slice(&encaps[..KYBER_CIPHERTEXT]);
        assert_eq!(run(3, &decaps_input), encaps[KYBER_CIPHERTEXT..]);
        decaps_input[KYBER_PRIVATE] ^= 1;
        let fallback = run(3, &decaps_input);
        assert_ne!(fallback, encaps[KYBER_CIPHERTEXT..]);
        assert_eq!(fallback, run(3, &decaps_input));
    }
}

#[test]
fn deterministic_dilithium_roundtrip_and_tampering() {
    for value in [0, 42, 255] {
        let pair = run(4, &[value; 32]);
        for message in [b"".as_slice(), b"Rust PQC", &[255; 167]] {
            let mut sign_input = pair[DILITHIUM_PUBLIC..].to_vec();
            sign_input.extend_from_slice(message);
            let signature = run(5, &sign_input);
            assert_eq!(signature.len(), DILITHIUM_SIGNATURE);
            assert_eq!(signature, run(5, &sign_input));
            let mut verify_input = pair[..DILITHIUM_PUBLIC].to_vec();
            verify_input.extend_from_slice(&signature);
            verify_input.extend_from_slice(message);
            assert_eq!(run(6, &verify_input), []);
            verify_input[DILITHIUM_PUBLIC] ^= 1;
            let mut output = [0x55; OUTPUT_CAPACITY];
            assert_eq!(
                process(6, &verify_input, &mut output),
                Err(Status::InvalidSignature)
            );
            assert!(output.iter().all(|byte| *byte == 0));
        }
    }
}

#[test]
fn malformed_sizes_and_short_output_never_panic() {
    for op in 0..=7 {
        for len in [0, 1, 31, 33, 63, 65, 1183, 1215, 3487, 3999, 5244] {
            let input = vec![0; len];
            let mut output = [0x55; OUTPUT_CAPACITY];
            assert!(
                process(op, &input, &mut output).is_err(),
                "op={op}, len={len}"
            );
            assert!(output.iter().all(|byte| *byte == 0));
        }
    }
    assert_eq!(
        process(1, &[0; 64], &mut [0; 3583]),
        Err(Status::InvalidParameters)
    );
    assert_eq!(
        process(4, &[0; 32], &mut [0; 5951]),
        Err(Status::InvalidParameters)
    );
    assert_eq!(
        process(6, &vec![0; INPUT_CAPACITY + 1], &mut []),
        Err(Status::InvalidParameters)
    );
}

#[test]
fn canonical_and_corrupted_packed_private_keys_are_rejected() {
    let pair = run(1, &[9; 64]);
    let mut encaps_input = pair[..KYBER_PUBLIC].to_vec();
    encaps_input.extend_from_slice(&[8; 32]);
    let encaps = run(2, &encaps_input);
    let mut original = pair[KYBER_PUBLIC..].to_vec();
    original.extend_from_slice(&encaps[..KYBER_CIPHERTEXT]);
    for offset in [0, 1152] {
        let mut bad = original.clone();
        bad[offset] = 255;
        bad[offset + 1] |= 15;
        assert_eq!(
            process(3, &bad, &mut [0; 32]),
            Err(Status::InvalidParameters)
        );
    }
    original[2336] ^= 1;
    assert_eq!(
        process(3, &original, &mut [0; 32]),
        Err(Status::InvalidParameters)
    );
    encaps_input[0] = 255;
    encaps_input[1] |= 15;
    assert_eq!(
        process(2, &encaps_input, &mut [0; OUTPUT_CAPACITY]),
        Err(Status::InvalidParameters)
    );

    let pair = run(4, &[7; 32]);
    for offset in [0, 64, 96, 1504, DILITHIUM_PRIVATE - 1] {
        let mut bad = pair[DILITHIUM_PUBLIC..].to_vec();
        bad[offset] ^= 255;
        assert_eq!(
            process(5, &bad, &mut [0; OUTPUT_CAPACITY]),
            Err(Status::InvalidParameters)
        );
    }
}

#[test]
fn message_limit_is_enforced_and_maximum_message_verifies() {
    let pair = run(4, &[13; 32]);
    let mut sign_input = pair[DILITHIUM_PUBLIC..].to_vec();
    sign_input.extend(std::iter::repeat_n(0x7a, MAX_MESSAGE));
    let signature = run(5, &sign_input);
    let mut verify_input = pair[..DILITHIUM_PUBLIC].to_vec();
    verify_input.extend_from_slice(&signature);
    verify_input.extend_from_slice(&sign_input[DILITHIUM_PRIVATE..]);
    assert_eq!(run(6, &verify_input), []);
    sign_input.push(0);
    verify_input.push(0);
    assert_eq!(
        process(5, &sign_input, &mut [0; OUTPUT_CAPACITY]),
        Err(Status::InvalidParameters)
    );
    assert_eq!(
        process(6, &verify_input, &mut []),
        Err(Status::InvalidParameters)
    );
}
