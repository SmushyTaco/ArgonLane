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

//! Build-only target descriptions and LLVM linker selection.
use crate::apple_sdk;
use std::{
    env, io,
    path::{self, PathBuf},
    process::Command,
};

/// Stable labels shared with the JVM's resource lookup and CI matrix.
pub const TARGETS: [(&str, &str); 10] = [
    ("windows-x64", "x86_64-pc-windows-msvc"),
    ("windows-arm64", "aarch64-pc-windows-msvc"),
    ("linux-x64", "x86_64-unknown-linux-gnu"),
    ("linux-arm64", "aarch64-unknown-linux-gnu"),
    ("linux-musl-x64", "x86_64-unknown-linux-musl"),
    ("linux-musl-arm64", "aarch64-unknown-linux-musl"),
    ("freebsd-x64", "x86_64-unknown-freebsd"),
    ("freebsd-arm64", "aarch64-unknown-freebsd"),
    ("macos-x64", "x86_64-apple-darwin"),
    ("macos-arm64", "aarch64-apple-darwin"),
];

pub fn target(name: &str) -> io::Result<(&'static str, &'static str)> {
    TARGETS.iter().copied().find(|(id, triple)| name == *id || name == *triple)
        .ok_or_else(|| io::Error::other(format!("Unsupported Rust target {name}. On Windows use Rustup's MSVC ABI toolchain with LLVM lld-link.")))
}

pub fn library(id: &str) -> &'static str {
    if id.starts_with("windows-") {
        "argonlane.dll"
    } else if id.starts_with("macos-") {
        "libargonlane.dylib"
    } else {
        "libargonlane.so"
    }
}

/// Read the actual compiler host. Never infer the target from the build machine.
pub fn host() -> io::Result<(&'static str, &'static str)> {
    let version = Command::new("rustc").arg("-vV").output()?;
    let text = String::from_utf8_lossy(&version.stdout);
    target(
        text.lines()
            .find_map(|line| line.strip_prefix("host: "))
            .ok_or_else(|| io::Error::other("Missing rustc host"))?,
    )
}

fn key(label: &str) -> String {
    format!(
        "ARGONLANE_SYSROOT_{}",
        label.replace('-', "_").to_ascii_uppercase()
    )
}

/// A foreign platform requires its actual SDK. Windows uses a native path list of
/// target import library directories. Darwin accepts a shared universal SDK.
pub fn roots(id: &str, host: &str) -> io::Result<Vec<PathBuf>> {
    let variable = key(id);
    let apple = id.starts_with("macos-");
    let windows = id.starts_with("windows-");
    let value = env::var_os(&variable).or_else(|| {
        if apple {
            env::var_os("ARGONLANE_MACOS_SDK")
        } else {
            None
        }
    });
    if apple
        && value.is_none()
        && let Some(sdk) = apple_sdk::first(PathBuf::from("..").as_path(), "sdk")?
    {
        apple_sdk::validate(&sdk)?;
        return Ok(vec![path::absolute(sdk)?]);
    }
    let Some(value) = value else {
        if id == host
            || (apple && host.starts_with("macos-"))
            || (windows && host.starts_with("windows-"))
        {
            return Ok(vec![]);
        }
        return Err(io::Error::other(format!(
            "{id} requires {variable} pointing to the target SDK or library directories"
        )));
    };
    let paths = if windows {
        env::split_paths(&value).collect()
    } else {
        vec![PathBuf::from(value)]
    };
    if paths.is_empty() || paths.iter().any(|p| !p.is_absolute() || !p.is_dir()) {
        return Err(io::Error::other(format!(
            "{variable} must contain existing absolute SDK paths"
        )));
    }
    Ok(paths)
}

/// Force LLVM on the host's build scripts as well as the requested target.
/// The Linux triple selects the glibc or musl ABI. No GCC or GNU linker is selected.
pub fn flags(triple: &str, roots: &[PathBuf]) -> io::Result<Vec<String>> {
    let (id, _) = target(triple)?;
    let mut args: Vec<String> = Vec::new();
    if id.starts_with("windows-") {
        args.extend([
            "-Clinker=lld-link".into(),
            "-Clink-arg=/Brepro".into(),
            "-Clink-arg=/timestamp:0".into(),
            "-Clink-arg=/debug:none".into(),
        ]);
        for path in roots {
            args.push(format!("-Lnative={}", path.display()));
        }
    } else {
        args.extend([
            "-Clinker=clang".into(),
            format!("-Clink-arg=--target={triple}"),
            "-Clink-arg=-fuse-ld=lld".into(),
        ]);
        if id.starts_with("macos-") {
            // ld64.lld generates a content-derived UUID. Do not use random temporary paths as install names.
            if let Some(root) = roots.first() {
                args.push(format!("-Clink-arg=-isysroot{}", root.display()));
            }
        } else {
            if triple.ends_with("-musl") {
                // A JVM-loaded cdylib must share the runtime's libc.
                args.push("-Ctarget-feature=-crt-static".into());
                args.push("-Clink-self-contained=no".into());
            }
            if id.starts_with("freebsd-") {
                // LLD on Windows can otherwise default to PE when Clang omits ELF emulation.
                let emulation = if id.ends_with("-arm64") {
                    "aarch64elf_fbsd"
                } else {
                    "elf_x86_64_fbsd"
                };
                args.push(format!("-Clink-arg=-Wl,-m,{emulation}"));
            }
            args.push("-Clink-arg=-Wl,--build-id=sha1".into());
            if let Some(root) = roots.first() {
                args.push(format!("-Clink-arg=--sysroot={}", root.display()));
            }
        }
    }
    if args.iter().any(|a| a.contains('\x1f')) {
        return Err(io::Error::other("Invalid linker path"));
    }
    Ok(args)
}

/// Reject a mislabeled libc before the JVM ever loads the shared object.
fn linux_abi(id: &str, bytes: &[u8]) -> bool {
    let contains = |name: &[u8]| bytes.windows(name.len()).any(|part| part == name);
    let musl = id.starts_with("linux-musl-");
    let soname: &[u8] = if id.ends_with("-arm64") {
        b"libc.musl-aarch64.so.1\0"
    } else {
        b"libc.musl-x86_64.so.1\0"
    };
    contains(soname) == musl && contains(b"libc.so.6\0") != musl
}

/// Check the linked file's object format, machine and shared-library type before packaging.
pub fn validate(id: &str, bytes: &[u8]) -> io::Result<()> {
    let arm = id.ends_with("-arm64");
    let invalid = || io::Error::other(format!("Expected a {id} shared library"));
    let word = |i: usize| {
        bytes
            .get(i..i + 2)
            .map(|v| u16::from_le_bytes([v[0], v[1]]))
    };
    let dword = |i: usize| {
        bytes
            .get(i..i + 4)
            .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
    };
    let ok = if id.starts_with("windows-") {
        let pe = dword(60).ok_or_else(invalid)? as usize;
        bytes.starts_with(b"MZ")
            && dword(pe) == Some(0x4550)
            && word(pe + 4) == Some(if arm { 0xaa64 } else { 0x8664 })
            && word(pe + 22).is_some_and(|f| f & 0x2000 != 0)
    } else if id.starts_with("macos-") {
        dword(0) == Some(0xfeedfacf)
            && dword(4) == Some(if arm { 0x0100000c } else { 0x01000007 })
            && dword(12) == Some(6)
            && bytes
                .windows(b"@rpath/libargonlane.dylib\0".len())
                .any(|part| part == b"@rpath/libargonlane.dylib\0")
    } else {
        bytes.starts_with(b"\x7fELF\x02\x01")
            && if id.starts_with("freebsd-") {
                bytes.get(7) == Some(&9)
            } else {
                matches!(bytes.get(7), Some(0 | 3))
            }
            && (!id.starts_with("linux-") || linux_abi(id, bytes))
            && word(16) == Some(3)
            && word(18) == Some(if arm { 183 } else { 62 })
    };
    if ok { Ok(()) } else { Err(invalid()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn matrix_uses_llvm_and_rejects_other_abis() {
        let mut ids = HashSet::new();
        for (id, triple) in TARGETS {
            assert!(ids.insert(id));
            assert_eq!(target(id).unwrap(), target(triple).unwrap());
            let options = flags(triple, &[]).unwrap();
            if id.starts_with("windows-") {
                assert!(options.contains(&"-Clinker=lld-link".to_string()));
                assert!(options.contains(&"-Clink-arg=/timestamp:0".to_string()));
            } else {
                assert!(options.contains(&"-Clinker=clang".to_string()));
                assert!(options.contains(&"-Clink-arg=-fuse-ld=lld".to_string()));
                assert!(options.contains(&format!("-Clink-arg=--target={triple}")));
            }
            assert_eq!(
                options
                    .iter()
                    .any(|arg| arg == "-Ctarget-feature=-crt-static"),
                id.starts_with("linux-musl-")
            );
            assert!(validate(id, &[0; 128]).is_err());
        }
        assert!(target("x86_64-pc-windows-gnu").is_err());
    }

    #[test]
    fn linux_abis_are_not_interchangeable() {
        for (cpu, name) in [("x64", "x86_64"), ("arm64", "aarch64")] {
            let glibc = format!("linux-{cpu}");
            let musl = format!("linux-musl-{cpu}");
            let soname = format!("libc.musl-{name}.so.1\0");
            assert!(linux_abi(&musl, soname.as_bytes()));
            assert!(!linux_abi(&glibc, soname.as_bytes()));
            assert!(linux_abi(&glibc, b"libc.so.6\0"));
            assert!(!linux_abi(&musl, b"libc.so.6\0"));
        }
    }

    #[test]
    fn darwin_requires_a_stable_install_name() {
        let mut file = vec![0xcf, 0xfa, 0xed, 0xfe, 12, 0, 0, 1, 0, 0, 0, 0, 6, 0, 0, 0];
        assert!(validate("macos-arm64", &file).is_err());
        file.extend_from_slice(b"@rpath/libargonlane.dylib\0");
        assert!(validate("macos-arm64", &file).is_ok());
        assert!(validate("macos-x64", &file).is_err());
        file[4] = 7;
        assert!(validate("macos-x64", &file).is_ok());
    }

    #[test]
    fn architectures_are_not_interchangeable() {
        let mut elf = [0; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[16] = 3;
        elf[18] = 183;
        elf[28..38].copy_from_slice(b"libc.so.6\0");
        assert!(validate("linux-arm64", &elf).is_ok());
        assert!(validate("freebsd-arm64", &elf).is_err());
        elf[7] = 9;
        assert!(validate("freebsd-arm64", &elf).is_ok());
        assert!(validate("linux-arm64", &elf).is_err());
        assert!(validate("linux-x64", &elf).is_err());
        assert!(validate("macos-arm64", &elf).is_err());
        assert!(validate("windows-arm64", &elf).is_err());
    }
}
