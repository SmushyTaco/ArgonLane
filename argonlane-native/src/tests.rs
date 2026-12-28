/*
 * Copyright 2026 Nikan Radan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Cross-module checks of the native ABI and upstream interoperability.

use super::*;
use crate::status::{INVALID_BUFFER, PANIC, error};
use argon2::{Algorithm, Argon2, AssociatedData, Error, Params, ParamsBuilder, Version};
use std::{mem::size_of_val, ptr, slice};

#[test]
fn abi_encodes_the_revision_and_alignment() {
    let declared = include_str!("abi.txt").trim();
    let revision = al_abi() >> 32;
    assert_eq!(revision.to_string(), declared);
    assert!((1..=i32::MAX as u64).contains(&revision));
    assert_eq!(al_abi() as u32, 64);
    assert_eq!(size_of::<Block>(), 1024);
}

#[test]
fn zeroize_respects_unaligned_ranges_and_rejects_invalid_lengths() {
    let mut data = [0xa5; 515];
    let ptr = data.as_mut_ptr();
    unsafe {
        assert_eq!(al_zeroize(ptr::null_mut(), 0), 0);
        assert_eq!(al_zeroize(ptr::null_mut(), 1), INVALID_BUFFER);
        assert_eq!(al_zeroize(ptr, usize::MAX), INVALID_BUFFER);
        assert_eq!(al_zeroize(ptr.add(1), 513), 0);
    }
    assert_eq!(data[0], 0xa5);
    assert_eq!(data[514], 0xa5);
    assert_eq!(data[1..514], [0; 513]);
}

/// Check the bridge translation against the same status contract as the Java reader.
#[test]
fn derivation_status_contract() {
    let invalid_b64 = AssociatedData::from_b64("!").unwrap_err();
    assert!(matches!(invalid_b64, Error::B64Encoding(_)));
    let expected = [
        (INVALID_BUFFER, "INVALID_BUFFER"),
        (error(Error::AdTooLong), "AD_TOO_LONG"),
        (error(Error::AlgorithmInvalid), "ALGORITHM_INVALID"),
        (error(invalid_b64), "INVALID_BASE64"),
        (error(Error::KeyIdTooLong), "KEY_ID_TOO_LONG"),
        (error(Error::MemoryTooLittle), "MEMORY_TOO_LITTLE"),
        (error(Error::MemoryTooMuch), "MEMORY_TOO_MUCH"),
        (error(Error::OutputTooShort), "OUTPUT_TOO_SHORT"),
        (error(Error::OutputTooLong), "OUTPUT_TOO_LONG"),
        (error(Error::PwdTooLong), "PASSWORD_TOO_LONG"),
        (error(Error::SaltTooShort), "SALT_TOO_SHORT"),
        (error(Error::SaltTooLong), "SALT_TOO_LONG"),
        (error(Error::SecretTooLong), "SECRET_TOO_LONG"),
        (error(Error::ThreadsTooFew), "THREADS_TOO_FEW"),
        (error(Error::ThreadsTooMany), "THREADS_TOO_MANY"),
        (error(Error::TimeTooSmall), "TIME_TOO_SMALL"),
        (error(Error::VersionInvalid), "VERSION_INVALID"),
        (error(Error::OutOfMemory), "OUT_OF_MEMORY"),
        (PANIC, "NATIVE_PANIC"),
    ];
    let rows = include_str!("../tests/fixtures/argonlane-status.txt").lines();
    assert_eq!(rows.clone().count(), expected.len());
    for (row, (status, name)) in rows.zip(expected) {
        assert_eq!(row, format!("{status} {name}"));
    }
}

#[test]
fn locking_rejects_invalid_ranges_before_system_calls() {
    let mut words = [0usize; 3];
    unsafe {
        assert!(al_page_size().is_power_of_two());
        assert_eq!(al_lock(ptr::null_mut(), 0, 1), -1);
        assert_eq!(al_lock_limits(words.as_mut_ptr(), 8, 1), -1);
        assert_eq!(al_lock_limits(words.as_mut_ptr(), 24, 2), -1);
        assert_eq!(al_lock_limits(words.as_mut_ptr(), 24, 0), 0);
    }
}

#[test]
fn exact_fill_and_cleanup() {
    let pwd = b"password";
    let salt = b"12345678";
    let pool = al_pool(2);
    assert!(!pool.is_null());
    let mut actual = vec![Block::default(); 32];
    let mut expected = actual.clone();
    let mut output = [0; 32];
    let mut invoke = |variant, n, blocks: &mut [Block]| unsafe {
        al_run(
            pool,
            variant,
            19,
            32,
            2,
            2,
            pwd.as_ptr(),
            pwd.len(),
            salt.as_ptr(),
            salt.len(),
            pwd.as_ptr(),
            0,
            pwd.as_ptr(),
            0,
            output.as_mut_ptr(),
            n,
            blocks.as_mut_ptr(),
            size_of_val(blocks),
        )
    };
    assert_eq!(invoke(2, 0, &mut actual), 0);
    let params = Params::new(32, 2, 2, None).unwrap();
    let engine = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    engine.fill_memory(pwd, salt, &mut expected).unwrap();
    for (a, b) in actual.iter().zip(&expected) {
        assert_eq!(a.as_ref(), b.as_ref());
    }
    let cleared = |b: &Block| b.as_ref().iter().all(|&w| w == 0);
    assert!(!actual.iter().all(cleared));
    assert_eq!(invoke(7, 32, &mut actual), 3);
    assert!(actual.iter().all(cleared));
    assert_eq!(invoke(2, 32, &mut expected), 0);
    assert!(expected.iter().all(cleared));
    assert_eq!(unsafe { al_close(pool) }, 0);
}

#[test]
fn upstream_phc_and_kdf() {
    use argon2::{Kdf, KeyId, PasswordHash, PasswordHasher, PasswordVerifier};
    // Shared with InteropTest and RustCrypto's phc_strings test suite.
    let encoded = "$argon2d$v=16$m=32,t=2,p=3,keyid=8PDw8A,data=Dw8PDw8P$AAAAAAAAAAA$KnH4gniiaFnDvlA1xev3yovC4cnrrI6tnHOYtmja90o";
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(2)
        .p_cost(3)
        .keyid(KeyId::new(&[240; 4]).unwrap())
        .data(AssociatedData::new(&[15; 6]).unwrap())
        .build()
        .unwrap();
    let engine = Argon2::new(Algorithm::Argon2d, Version::V0x10, params);
    let hash: PasswordHash = engine
        .hash_password_with_salt(b"password", &[0; 8])
        .unwrap();
    assert_eq!(hash.to_string(), encoded);
    engine.verify_password(b"password", encoded).unwrap();
    let mut raw = [0; 32];
    engine.derive_key(b"password", &[0; 8], &mut raw).unwrap();
    assert_eq!(hash.hash.unwrap().as_bytes(), raw);
}

/// Reject malformed framing before reading inputs or selecting fill mode.
#[test]
fn packed_layout_and_erasure() {
    let pool = al_pool(1);
    assert!(!pool.is_null());
    let mut region = vec![Block::default(); 9];
    let work = region.as_mut_ptr();
    let size = 8 * size_of::<Block>();
    let block = unsafe { work.add(8).cast::<u8>() };
    let invoke = |ptr, len, pn, sn, on, wn| unsafe {
        al_packed(pool, 2, 19, 8, 1, 1, ptr, len, pn, sn, on, work, wn)
    };
    for (pn, sn, on) in [
        (80, 16, 32),
        (0, 16, 0),
        (usize::MAX, 16, 32),
        (0, usize::MAX, 32),
        (0, 16, usize::MAX),
    ] {
        assert_eq!(invoke(block, 128, pn, sn, on, size), INVALID_BUFFER);
    }
    for len in [0, 127, 129, usize::MAX] {
        assert_eq!(invoke(block, len, 0, 16, 32, size), INVALID_BUFFER);
    }
    assert_eq!(
        invoke(ptr::null_mut(), 128, 0, 16, 32, size),
        INVALID_BUFFER
    );
    assert_eq!(invoke(work.cast(), 128, 0, 16, 32, size), INVALID_BUFFER);
    assert_eq!(invoke(block, 128, 0, 16, 32, usize::MAX), INVALID_BUFFER);
    assert_eq!(invoke(block, 128, 0, 16, 32, size - 1), INVALID_BUFFER);
    // The staging area may follow the workspace exactly, without any gap.
    unsafe { block.write_bytes(7, 128) };
    assert_eq!(invoke(block, 128, 79, 16, 32, size), 0);
    let mut expected = [0; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, None).unwrap(),
    )
    .hash_password_into(&[7; 79], &[7; 16], &mut expected)
    .unwrap();
    let staged = unsafe { slice::from_raw_parts(block, 128) };
    assert_eq!(&staged[..95], &[7; 95]);
    assert_eq!(&staged[95..127], &expected);
    assert_eq!(staged[127], 7);
    assert!(
        region[..8]
            .iter()
            .all(|b| b.as_ref().iter().all(|&w| w == 0))
    );
    // A valid layout with an invalid revision enters the same cleanup guard.
    region[0].as_mut()[0] = 1;
    let work = region.as_mut_ptr();
    let block = unsafe { work.add(8).cast::<u8>() };
    let status = unsafe { al_packed(pool, 2, 0, 8, 1, 1, block, 128, 0, 16, 32, work, size) };
    assert_eq!(status, 17);
    assert!(
        region[..8]
            .iter()
            .all(|b| b.as_ref().iter().all(|&w| w == 0))
    );
    assert_eq!(unsafe { al_close(pool) }, 0);
}

/// Compare every tag byte at the exact packing boundary and preserve the sentinel.
#[test]
fn packed_verification_distinguishes_mismatch_and_errors() {
    let pool = al_pool(1);
    assert!(!pool.is_null());
    let mut scratch = vec![Block::default(); 8];
    let mut bytes = [0x5au8; 128];
    let size = 8192;
    let mut tag = [0u8; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, Some(32)).unwrap(),
    )
    .hash_password_into(&bytes[..47], &bytes[47..63], &mut tag)
    .unwrap();
    for changed in 0..=32 {
        bytes[95..127].copy_from_slice(&tag);
        if changed < 32 {
            bytes[95 + changed] ^= 1;
        }
        let status = unsafe {
            al_verify_packed(
                pool,
                2,
                19,
                8,
                1,
                1,
                bytes.as_mut_ptr(),
                128,
                47,
                16,
                32,
                scratch.as_mut_ptr(),
                size,
            )
        };
        assert_eq!(status, if changed == 32 { 0 } else { -1 });
        assert_eq!(&bytes[63..95], &[0; 32]);
        assert_eq!(bytes[127], 0x5a);
        assert!(scratch.iter().all(|b| b.as_ref().iter().all(|&w| w == 0)));
    }
    let mut check = |version, pn, on| unsafe {
        al_verify_packed(
            pool,
            2,
            version,
            8,
            1,
            1,
            bytes.as_mut_ptr(),
            128,
            pn,
            16,
            on,
            scratch.as_mut_ptr(),
            size,
        )
    };
    assert_eq!(check(19, 48, 32), INVALID_BUFFER);
    assert_eq!(check(19, usize::MAX, 32), INVALID_BUFFER);
    assert_eq!(check(19, 0, usize::MAX), INVALID_BUFFER);
    assert_eq!(check(19, 0, 0), INVALID_BUFFER);
    assert_eq!(check(0, 47, 32), 17);
    assert_eq!(unsafe { al_close(pool) }, 0);
}

/// Both plain and appended staging allocations start zeroed and aligned.
#[test]
fn private_scratch_layout() {
    assert_eq!(al_reserve(0), 0);
    assert_eq!(al_reserve(usize::MAX), 0);
    assert_eq!(unsafe { al_release(0, 8192) }, INVALID_BUFFER);
    for n in [8192, 8192 + 128] {
        let address = al_reserve(n);
        assert_ne!(address, 0);
        assert_eq!(address % 64, 0);
        let ptr = ptr::with_exposed_provenance_mut::<u8>(address);
        let bytes = unsafe { slice::from_raw_parts_mut(ptr, n) };
        assert!(bytes.iter().all(|&b| b == 0));
        assert_eq!(unsafe { al_release(address, n) }, 0);
    }
}

/// General verification checks the whole supplied reference and never exports the candidate.
#[test]
fn general_verification_handles_long_tags_and_invalid_ranges() {
    let pool = al_pool(1);
    assert!(!pool.is_null());
    let mut scratch = vec![Block::default(); 8];
    let workspace = scratch.as_mut_ptr();
    let password = [0x41u8; 180];
    let salt = [0x42u8; 16];
    let pepper = [0x43u8; 32];
    let data = [0x44u8; 7];
    let mut tag = [0u8; 129];
    let params = ParamsBuilder::new()
        .m_cost(8)
        .t_cost(1)
        .p_cost(1)
        .data(AssociatedData::new(&data).unwrap())
        .build()
        .unwrap();
    Argon2::new_with_secret(&pepper, Algorithm::Argon2id, Version::V0x13, params)
        .unwrap()
        .hash_password_into(&password, &salt, &mut tag)
        .unwrap();
    let mut actual = [0u8; 129];
    let run = |out, reference, len, version| unsafe {
        al_verify(
            pool,
            2,
            version,
            8,
            1,
            1,
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            pepper.as_ptr(),
            pepper.len(),
            data.as_ptr(),
            data.len(),
            out,
            129,
            workspace,
            8192,
            reference,
            len,
        )
    };
    for offset in [None, Some(0), Some(64), Some(128)] {
        let mut expected = tag;
        if let Some(i) = offset {
            expected[i] ^= 1;
        }
        let snapshot = expected;
        actual.fill(0xab);
        assert_eq!(
            run(actual.as_mut_ptr(), expected.as_ptr(), 129, 19),
            if offset.is_some() { -1 } else { 0 }
        );
        assert_eq!(expected, snapshot);
        assert_eq!(actual, [0; 129]);
        assert!(scratch.iter().all(|b| b.as_ref().iter().all(|&w| w == 0)));
    }
    let ptr = actual.as_mut_ptr();
    assert_eq!(run(ptr, ptr, 129, 19), INVALID_BUFFER);
    assert_eq!(run(ptr, workspace.cast(), 129, 19), INVALID_BUFFER);
    assert_eq!(run(ptr, ptr::null(), 129, 19), INVALID_BUFFER);
    assert_eq!(run(ptr, tag.as_ptr(), 128, 19), INVALID_BUFFER);
    assert_eq!(run(ptr, tag.as_ptr(), 129, 0), 17);
    assert_eq!(unsafe { al_close(pool) }, 0);
}

/// Only an exact extended fit is valid. The logical workspace excludes staging.
#[test]
fn extended_verification_layout() {
    let pool = al_pool(1);
    assert!(!pool.is_null());
    let mut scratch = vec![Block::default(); 8];
    let mut block = [0x33u8; 130];
    let mut expected = [0u8; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, Some(32)).unwrap(),
    )
    .hash_password_into(&block[..48], &block[48..64], &mut expected)
    .unwrap();
    block[96..128].copy_from_slice(&expected);
    let mut invoke = |ptr, len| unsafe {
        al_verify_packed(
            pool,
            2,
            19,
            8,
            1,
            1,
            ptr,
            len,
            48,
            16,
            32,
            scratch.as_mut_ptr(),
            8192,
        )
    };
    assert_eq!(invoke(block.as_mut_ptr(), 128), INVALID_BUFFER);
    assert_eq!(invoke(block.as_mut_ptr(), 130), INVALID_BUFFER);
    assert_eq!(invoke(block.as_mut_ptr(), 129), 0);
    assert_eq!(block[64..96], [0u8; 32]);
    assert_eq!(block[96..128], expected);
    assert_eq!(block[128], 0x33);
    assert_eq!(unsafe { al_close(pool) }, 0);
}
