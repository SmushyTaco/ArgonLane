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

//! Validated Argon2 operations and workspace erasure.

use crate::status::{INVALID_BUFFER, PANIC, error};
use crate::workers::Workers;
use argon2::{Algorithm, Argon2, AssociatedData, Block, Error, ParamsBuilder, Version};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    slice,
};
use zeroize::Zeroize;

struct Guard<'a> {
    blocks: &'a mut [Block],
    keep: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if !self.keep {
            for b in &mut *self.blocks {
                b.zeroize();
            }
        }
    }
}

/// # Safety
/// Each buffer must be non-null and live for the entire call, even across workers.
/// The two writable regions may not overlap any other buffer. The caller holds
/// an active pool lease. Zero output length selects the exposed fill operation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_run(
    pool: *const Workers,
    variant: i32,
    version: i32,
    m: u32,
    t: u32,
    p: u32,
    password: *const u8,
    pn: usize,
    salt: *const u8,
    sn: usize,
    secret: *const u8,
    kn: usize,
    data: *const u8,
    dn: usize,
    out: *mut u8,
    on: usize,
    workspace: *mut Block,
    wn: usize,
) -> i32 {
    if pool.is_null()
        || workspace.is_null()
        || !workspace.is_aligned()
        || wn > isize::MAX as usize
        || !wn.is_multiple_of(size_of::<Block>())
    {
        return INVALID_BUFFER;
    }
    let mut ranges = [(0usize, 0usize); 6];
    for (i, (addr, len)) in [
        (password as usize, pn),
        (salt as usize, sn),
        (secret as usize, kn),
        (data as usize, dn),
        (out as usize, on),
        (workspace as usize, wn),
    ]
    .into_iter()
    .enumerate()
    {
        let Some(end) = addr.checked_add(len) else {
            return INVALID_BUFFER;
        };
        if addr == 0 || (i != 5 && len > u32::MAX as usize) {
            return INVALID_BUFFER;
        }
        if i >= 4
            && len > 0
            && ranges[..i]
                .iter()
                .any(|&(a, b)| a < b && addr < b && a < end)
        {
            return INVALID_BUFFER;
        }
        ranges[i] = (addr, end);
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut guard = Guard {
            blocks: unsafe { slice::from_raw_parts_mut(workspace, wn / size_of::<Block>()) },
            keep: false,
        };
        let algorithm = match variant {
            0 => Algorithm::Argon2d,
            1 => Algorithm::Argon2i,
            2 => Algorithm::Argon2id,
            _ => return 3,
        };
        let Ok(v) = Version::try_from(version as u32) else {
            return 17;
        };
        let (pwd, salt, key, ad) = unsafe {
            (
                slice::from_raw_parts(password, pn),
                slice::from_raw_parts(salt, sn),
                slice::from_raw_parts(secret, kn),
                slice::from_raw_parts(data, dn),
            )
        };
        let result = (|| -> Result<(), Error> {
            let params = ParamsBuilder::new()
                .m_cost(m)
                .t_cost(t)
                .p_cost(p)
                .data(AssociatedData::new(ad)?)
                .build()?;
            if guard.blocks.len() < params.block_count() {
                return Err(Error::MemoryTooLittle);
            }
            let engine = Argon2::new_with_secret(key, algorithm, v, params)?;
            let Some(workers) = (unsafe { &*pool }).pool() else {
                return Err(Error::ThreadsTooFew);
            };
            if on == 0 {
                workers.install(|| engine.fill_memory(pwd, salt, &mut *guard.blocks))?;
                guard.keep = true;
            } else {
                let output = unsafe { slice::from_raw_parts_mut(out, on) };
                workers.install(|| {
                    engine.hash_password_into_with_memory(pwd, salt, output, &mut *guard.blocks)
                })?;
            }
            Ok(())
        })();
        result.map_or_else(error, |_| 0)
    }))
    .unwrap_or(PANIC)
}

/// Derives a tag in a contiguous 128-byte staging area. The last byte is
/// reserved for the non-null empty secret and associated data arguments.
///
/// # Safety
/// The caller leases a live pool, a writable staging area of `len` bytes
/// and a workspace of `wn` bytes, all valid until the call returns.
/// The caller must wipe the staging area even on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_packed(
    pool: *const Workers,
    variant: i32,
    version: i32,
    m: u32,
    t: u32,
    p: u32,
    block: *mut u8,
    len: usize,
    pn: usize,
    sn: usize,
    on: usize,
    workspace: *mut Block,
    wn: usize,
) -> i32 {
    if len != 128 {
        return INVALID_BUFFER;
    }
    unsafe {
        derive_packed(
            pool, variant, version, m, t, p, block, len, pn, sn, on, workspace, wn,
        )
    }
}

/// The staging range is exactly the size validated by the selected caller.
#[allow(clippy::too_many_arguments)]
unsafe fn derive_packed(
    pool: *const Workers,
    variant: i32,
    version: i32,
    m: u32,
    t: u32,
    p: u32,
    block: *mut u8,
    len: usize,
    pn: usize,
    sn: usize,
    on: usize,
    workspace: *mut Block,
    wn: usize,
) -> i32 {
    // Bound each length before addition. A zero tag would select fill mode.
    if block.is_null() || pn >= len || sn >= len || on == 0 || on >= len || pn + sn + on >= len {
        return INVALID_BUFFER;
    }
    let start = block as usize;
    let base = workspace as usize;
    let (Some(end), Some(limit)) = (start.checked_add(len), base.checked_add(wn)) else {
        return INVALID_BUFFER;
    };
    if start < limit && base < end {
        return INVALID_BUFFER;
    }
    // All subranges are in bounds and disjoint. Delegate the remaining checks,
    // worker dispatch and guarded workspace erasure to the general entry point.
    unsafe {
        let empty = block.add(len - 1);
        al_run(
            pool,
            variant,
            version,
            m,
            t,
            p,
            block,
            pn,
            block.add(pn),
            sn,
            empty,
            0,
            empty,
            0,
            block.add(pn + sn),
            on,
            workspace,
            wn,
        )
    }
}

/// Compare a packed tag without publishing the computed bytes to the JVM.
/// The expected tag follows the computed tag. A mismatch is a normal result (-1).
///
/// # Safety
/// Same leases as [`al_packed`]. Above 128 bytes the staging length must fit
/// both tags, both inputs and one sentinel exactly. The caller initializes the expected
/// tag before entry and erases the entire staging area on every exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_verify_packed(
    pool: *const Workers,
    variant: i32,
    version: i32,
    m: u32,
    t: u32,
    p: u32,
    block: *mut u8,
    len: usize,
    pn: usize,
    sn: usize,
    on: usize,
    workspace: *mut Block,
    wn: usize,
) -> i32 {
    // All targets are 64-bit. Bound each input before summing the two tag ranges.
    if pn > u32::MAX as usize
        || sn > u32::MAX as usize
        || on > u32::MAX as usize
        || len != (pn + sn + 2 * on + 1).max(128)
    {
        return INVALID_BUFFER;
    }
    // The packed derivation validates both regions, including the spare sentinel.
    let status = unsafe {
        derive_packed(
            pool, variant, version, m, t, p, block, len, pn, sn, on, workspace, wn,
        )
    };
    if status != 0 {
        return status;
    }
    let candidate = unsafe { block.add(pn + sn) };
    unsafe { compare_and_clear(candidate, candidate.add(on), on) }
}

/// Derive and compare arbitrary equal-length tags in one call. A mismatch
/// returns -1. Other nonzero statuses retain the derivation error code.
///
/// # Safety
/// The caller upholds the leases of [`al_run`], supplies a readable expected
/// tag disjoint from writable memory, and wipes staging even on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_verify(
    pool: *const Workers,
    variant: i32,
    version: i32,
    m: u32,
    t: u32,
    p: u32,
    password: *const u8,
    pn: usize,
    salt: *const u8,
    sn: usize,
    secret: *const u8,
    kn: usize,
    data: *const u8,
    dn: usize,
    out: *mut u8,
    on: usize,
    workspace: *mut Block,
    wn: usize,
    expected: *const u8,
    en: usize,
) -> i32 {
    if expected.is_null() || en != on || en == 0 || en > u32::MAX as usize {
        return INVALID_BUFFER;
    }
    let start = expected as usize;
    let Some(end) = start.checked_add(en) else {
        return INVALID_BUFFER;
    };
    for (addr, len) in [(out as usize, on), (workspace as usize, wn)] {
        let Some(limit) = addr.checked_add(len) else {
            return INVALID_BUFFER;
        };
        if start < limit && addr < end {
            return INVALID_BUFFER;
        }
    }
    let status = unsafe {
        al_run(
            pool, variant, version, m, t, p, password, pn, salt, sn, secret, kn, data, dn, out, on,
            workspace, wn,
        )
    };
    if status != 0 {
        return status;
    }
    unsafe { compare_and_clear(out, expected, on) }
}

/// Both callers validate disjoint ranges of the same nonzero length before deriving.
unsafe fn compare_and_clear(candidate: *mut u8, expected: *const u8, len: usize) -> i32 {
    use ctutils::CtEq;
    let candidate = unsafe { slice::from_raw_parts_mut(candidate, len) };
    let expected = unsafe { slice::from_raw_parts(expected, len) };
    let equal = candidate.ct_eq(expected);
    candidate.zeroize();
    if bool::from(equal) { 0 } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::al_pool;

    #[test]
    fn cleanup_on_unwind() {
        let mut blocks = [Block::default()];
        blocks[0].as_mut()[0] = 1;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = Guard {
                blocks: &mut blocks,
                keep: false,
            };
            panic!("test");
        }));
        assert!(result.is_err());
        assert_eq!(blocks[0].as_ref()[0], 0);
        assert!(al_pool(0).is_null());
    }
}
