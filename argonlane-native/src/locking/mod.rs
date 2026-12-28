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

//! Shared FFM boundary for page locking and process limits.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::io;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
use windows as platform;

/// Host page size for isolating small sensitive allocations. Zero indicates failure.
#[unsafe(no_mangle)]
pub extern "C" fn al_page_size() -> u64 {
    platform::page_size()
}

/// Preserve the calling thread's error before any subsequent native call.
fn os_error() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .filter(|code| *code > 0)
        .unwrap_or(-1)
}

/// # Safety
/// The region belongs to an active, page-aligned JVM allocation.
/// Returns zero on success, a positive OS error or -1 for an invalid or unknown failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_lock(addr: *mut u8, len: usize, acquire: i32) -> i32 {
    if addr.is_null() || len == 0 {
        return -1;
    }
    let failed = unsafe { platform::lock_failed(addr, len, acquire != 0) };
    if failed { os_error() } else { 0 }
}

/// Read (0) or update (1) this process's Windows working set or Unix RLIMIT_MEMLOCK.
/// Returns zero, an OS error, -1 for malformed data or -3 for a changed resource limit.
/// # Safety
/// The caller owns three aligned, writable 64-bit words. Windows uses minimum, maximum
/// and flags. Unix uses soft, hard and the expected previous soft limit on writes.
/// An all-ones word represents an unlimited Unix limit on every target.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_lock_limits(data: *mut usize, len: usize, write: i32) -> i32 {
    if data.is_null() || len != 24 || !data.is_aligned() || !matches!(write, 0 | 1) {
        return -1;
    }
    unsafe { platform::limits(data, write == 1) }
}
