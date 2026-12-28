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

//! Windows page locking and working-set limits.

use super::os_error;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemInfo(info: *mut u32);
    fn VirtualLock(addr: *mut u8, len: usize) -> i32;
    fn VirtualUnlock(addr: *mut u8, len: usize) -> i32;
    fn GetCurrentProcess() -> *mut u8;
    fn GetProcessWorkingSetSizeEx(
        process: *mut u8,
        minimum: *mut usize,
        maximum: *mut usize,
        flags: *mut u32,
    ) -> i32;
    fn SetProcessWorkingSetSizeEx(
        process: *mut u8,
        minimum: usize,
        maximum: usize,
        flags: u32,
    ) -> i32;
}

pub(super) fn page_size() -> u64 {
    // SYSTEM_INFO has 48 bytes on both supported 64-bit Windows ABIs.
    // dwPageSize is the second DWORD, distinct from dwAllocationGranularity.
    let mut info = [0u64; 6];
    unsafe { GetSystemInfo(info.as_mut_ptr().cast()) };
    info[0] >> 32
}

/// # Safety
/// The validated page range must stay live for the system call.
pub(super) unsafe fn lock_failed(addr: *mut u8, len: usize, acquire: bool) -> bool {
    unsafe {
        (if acquire {
            VirtualLock(addr, len)
        } else {
            VirtualUnlock(addr, len)
        }) == 0
    }
}

/// # Safety
/// The caller supplies three aligned, writable words for this process.
pub(super) unsafe fn limits(data: *mut usize, write: bool) -> i32 {
    unsafe {
        let process = GetCurrentProcess();
        let ok = if !write {
            let mut flags = 0;
            let ok = GetProcessWorkingSetSizeEx(process, data, data.add(1), &mut flags);
            *data.add(2) = flags as usize;
            ok
        } else {
            let min = *data;
            let max = *data.add(1);
            if min == 0 || min > max || max > isize::MAX as usize {
                return -1;
            }
            SetProcessWorkingSetSizeEx(process, min, max, *data.add(2) as u32)
        };
        if ok == 0 { os_error() } else { 0 }
    }
}
