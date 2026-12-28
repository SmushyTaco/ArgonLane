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

//! Private ArgonLane FFM ABI. The JVM leases scratch and workers for each operation.

mod execution;
mod locking;
mod status;
mod workers;

#[cfg(test)]
mod tests;

use argon2::Block;
pub use execution::{al_packed, al_run, al_verify, al_verify_packed};
pub use locking::{al_lock, al_lock_limits, al_page_size};
use status::INVALID_BUFFER;
use std::{
    alloc::{self, Layout},
    mem::MaybeUninit,
    ptr, slice,
};
pub use workers::{Workers, al_close, al_pool};

/// Positive Java-compatible revision shared with Gradle and the generated FFM binding.
const ABI_REVISION: u32 = include!("abi.txt");
const _: () = assert!(ABI_REVISION > 0 && ABI_REVISION <= i32::MAX as u32);
const _: () = assert!(size_of::<Block>() == 1024 && align_of::<Block>() == 64);

/// Packed ABI revision and required workspace alignment.
#[unsafe(no_mangle)]
pub extern "C" fn al_abi() -> u64 {
    (u64::from(ABI_REVISION) << 32) | align_of::<Block>() as u64
}

/// Erase a writable byte range, including any uninitialized padding.
///
/// # Safety
/// For a nonempty range the caller must grant exclusive access to one live,
/// writable allocation for the entire call. No pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_zeroize(ptr: *mut u8, len: usize) -> i32 {
    use zeroize::Zeroize;
    if len == 0 {
        return 0;
    }
    if ptr.is_null() || len > isize::MAX as usize || ptr.addr().checked_add(len).is_none() {
        return INVALID_BUFFER;
    }
    // SAFETY: the caller owns this range. MaybeUninit permits uninitialized bytes.
    let bytes = unsafe { slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), len) };
    bytes.zeroize();
    0
}

/// Allocate a zeroed, aligned workspace for one private JVM arena. Zero means
/// the request failed. No Rust reference survives the return to the JVM.
#[unsafe(no_mangle)]
pub extern "C" fn al_reserve(size: usize) -> usize {
    let Ok(layout) = Layout::from_size_align(size, align_of::<Block>()) else {
        return 0;
    };
    if size == 0 {
        return 0;
    }
    unsafe { alloc::alloc_zeroed(layout) }.expose_provenance()
}

/// Release an allocation after workspace and staging erasure.
///
/// # Safety
/// Pass exactly the live base and size returned by [`al_reserve`], once, after
/// the owning arena has closed and no borrower can access the allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_release(address: usize, size: usize) -> i32 {
    let ptr = ptr::with_exposed_provenance_mut::<u8>(address);
    let Ok(layout) = Layout::from_size_align(size, align_of::<Block>()) else {
        return INVALID_BUFFER;
    };
    if ptr.is_null() || !ptr.cast::<Block>().is_aligned() || size == 0 {
        return INVALID_BUFFER;
    }
    unsafe { alloc::dealloc(ptr, layout) };
    0
}
