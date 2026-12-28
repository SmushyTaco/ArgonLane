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

//! Status codes shared with the JVM reader.

use argon2::Error;

pub(crate) const INVALID_BUFFER: i32 = 1;
pub(crate) const PANIC: i32 = 99;

pub(crate) fn error(e: Error) -> i32 {
    match e {
        Error::AdTooLong => 2,
        Error::AlgorithmInvalid => 3,
        Error::B64Encoding(_) => 4,
        Error::KeyIdTooLong => 5,
        Error::MemoryTooLittle => 6,
        Error::MemoryTooMuch => 7,
        Error::OutputTooShort => 8,
        Error::OutputTooLong => 9,
        Error::PwdTooLong => 10,
        Error::SaltTooShort => 11,
        Error::SaltTooLong => 12,
        Error::SecretTooLong => 13,
        Error::ThreadsTooFew => 14,
        Error::ThreadsTooMany => 15,
        Error::TimeTooSmall => 16,
        Error::VersionInvalid => 17,
        Error::OutOfMemory => 18,
    }
}
