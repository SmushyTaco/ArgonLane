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

//! Bounded Rayon pools and explicit worker teardown.

use crate::status::PANIC;
use rayon::{ThreadBuilder, ThreadPool, ThreadPoolBuilder};
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    thread::{Builder, JoinHandle},
};

/// Own all OS thread handles, including those started before a failed pool build.
/// Dropping a Rayon pool only signals exit. Joining also waits for worker teardown.
#[derive(Default)]
pub struct Workers {
    pool: Option<ThreadPool>,
    threads: Vec<JoinHandle<()>>,
}

impl Workers {
    pub(crate) fn pool(&self) -> Option<&ThreadPool> {
        self.pool.as_ref()
    }

    fn spawn(&mut self, worker: ThreadBuilder) -> io::Result<()> {
        let name = format!("argonlane-{}", worker.index());
        self.threads
            .push(Builder::new().name(name).spawn(move || worker.run())?);
        Ok(())
    }

    fn shutdown(&mut self) -> bool {
        drop(self.pool.take());
        let mut success = true;
        for thread in self.threads.drain(..) {
            success &= thread.join().is_ok();
        }
        success
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Creates a bounded pool or returns null if startup fails.
#[unsafe(no_mangle)]
pub extern "C" fn al_pool(count: i32) -> *mut Workers {
    if !(1..=1024).contains(&count) {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let mut workers = Workers::default();
        workers.threads.reserve(count as usize);
        let result = ThreadPoolBuilder::new()
            .num_threads(count as usize)
            .spawn_handler(|thread| workers.spawn(thread))
            .build();
        match result {
            Ok(pool) => {
                workers.pool = Some(pool);
                Box::into_raw(Box::new(workers))
            }
            Err(_) => ptr::null_mut(),
        }
    })
    .unwrap_or(ptr::null_mut())
}

/// # Safety
/// Pass a pool returned by al_pool exactly once, after the last use, from a non-worker thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn al_close(pool: *mut Workers) -> i32 {
    if pool.is_null() {
        return 1;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        unsafe { Box::from_raw(pool) }.shutdown()
    })) {
        Ok(true) => 0,
        _ => PANIC,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_waits_for_worker_exit_and_partial_startup() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        for fail_last in [true, false] {
            let mut workers = Workers::default();
            let exited = Arc::new(AtomicUsize::new(0));
            let completed = exited.clone();
            let result = ThreadPoolBuilder::new()
                .num_threads(3)
                .exit_handler(move |_| {
                    completed.fetch_add(1, Ordering::SeqCst);
                })
                .spawn_handler(|thread| {
                    if fail_last && thread.index() == 2 {
                        return Err(io::Error::other("test startup failure"));
                    }
                    workers.spawn(thread)
                })
                .build();
            assert_eq!(result.is_err(), fail_last);
            workers.pool = result.ok();
            let expected = if fail_last { 2 } else { 3 };
            assert_eq!(workers.threads.len(), expected);
            assert!(workers.shutdown());
            assert_eq!(exited.load(Ordering::SeqCst), expected);
        }
    }
}
