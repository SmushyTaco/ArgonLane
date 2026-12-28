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

//! Unix page locking and soft resource limits.

use super::os_error;
use libc::{
    _SC_PAGESIZE, EOVERFLOW, RLIM_INFINITY, RLIMIT_MEMLOCK, getrlimit, mlock, munlock, rlim_t,
    rlimit, setrlimit, sysconf,
};

pub(super) fn page_size() -> u64 {
    u64::try_from(unsafe { sysconf(_SC_PAGESIZE) }).unwrap_or(0)
}

/// # Safety
/// The validated page range must stay live for the system call.
pub(super) unsafe fn lock_failed(addr: *mut u8, len: usize, acquire: bool) -> bool {
    unsafe {
        (if acquire {
            mlock(addr.cast(), len)
        } else {
            munlock(addr.cast(), len)
        }) != 0
    }
}

/// # Safety
/// The caller supplies three aligned, writable words for this process.
pub(super) unsafe fn limits(data: *mut usize, write: bool) -> i32 {
    unix_limits(unsafe { &mut *data.cast::<[usize; 3]>() }, write)
}

/// Map the target's own infinity sentinel without confusing it with a finite JVM size.
fn limit_word(value: rlim_t) -> Option<usize> {
    if value == RLIM_INFINITY {
        Some(usize::MAX)
    } else {
        isize::try_from(value).ok()?.try_into().ok()
    }
}

/// Re-read both limits immediately before a write. Never construct a new hard limit.
fn unix_limits(data: &mut [usize; 3], write: bool) -> i32 {
    let mut limits = rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { getrlimit(RLIMIT_MEMLOCK, &mut limits) } != 0 {
        return os_error();
    }
    let (Some(soft), Some(hard)) = (limit_word(limits.rlim_cur), limit_word(limits.rlim_max))
    else {
        return EOVERFLOW;
    };
    if !write {
        *data = [soft, hard, 0];
        return 0;
    }
    if data[1] != hard || data[2] != soft {
        return -3;
    }
    let requested = data[0];
    if requested > hard || requested > isize::MAX as usize || requested == RLIM_INFINITY as usize {
        return -1;
    }
    limits.rlim_cur = requested as rlim_t;
    if unsafe { setrlimit(RLIMIT_MEMLOCK, &limits) } != 0 {
        return os_error();
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_limits_preserve_infinity_and_reject_stale_updates() {
        assert_eq!(limit_word(RLIM_INFINITY), Some(usize::MAX));
        assert_eq!(limit_word(0), Some(0));
        let mut words = [0; 3];
        assert_eq!(unix_limits(&mut words, false), 0);
        let [soft, hard, _] = words;
        assert_eq!(unix_limits(&mut [soft, hard, !soft], true), -3);
        assert_eq!(unix_limits(&mut [soft, !hard, soft], true), -3);
        assert_eq!(unix_limits(&mut [usize::MAX, hard, soft], true), -1);
    }
}
