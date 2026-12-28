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

//! Build-only Cargo driver. Compile with rustc; never link this into the FFM bridge.
mod apple_sdk;
mod llvm;
use std::{
    env,
    ffi::OsString,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, Write},
    path::{self, Path, PathBuf},
    process::{self, Command, ExitCode},
    time::{SystemTime, UNIX_EPOCH},
};

const MAP: &str = "ARGONLANE_BUILD_REMAP";
const HOST_FLAGS: &str = "ARGONLANE_HOST_LLVM";
const TARGET_FLAGS: &str = "ARGONLANE_TARGET_LLVM";
const NEXT: &str = "ARGONLANE_NEXT_WRAPPER";

/// Include symlink targets and both Windows separator conventions. More specific
/// roots go last because rustc uses the last matching remap.
fn add_root(
    roots: &mut Vec<(String, &'static str)>,
    path: &Path,
    alias: &'static str,
) -> io::Result<()> {
    let absolute = path::absolute(path)?;
    let canonical = absolute.canonicalize().ok();
    for path in [Some(absolute), canonical].into_iter().flatten() {
        if path.parent().is_none() {
            continue;
        }
        let raw = path
            .to_str()
            .ok_or_else(|| io::Error::other("Non-UTF-8 build root"))?;
        let normal = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        for spelling in [raw, normal, &normal.replace('\\', "/")] {
            if spelling.contains('\x1f') {
                return Err(io::Error::other("Invalid build root"));
            }
            if !roots.iter().any(|(p, _)| p == spelling) {
                roots.push((spelling.to_owned(), alias));
            }
        }
    }
    Ok(())
}

fn mappings(target: &Path) -> io::Result<Vec<(String, &'static str)>> {
    let mut roots = Vec::new();
    let home = env::home_dir().ok_or_else(|| io::Error::other("No home directory"))?;
    let cargo = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".cargo"));
    add_root(&mut roots, &env::temp_dir(), "/__argonlane/temp")?;
    add_root(&mut roots, &home, "/__argonlane/user")?;
    add_root(&mut roots, &cargo, "/__argonlane/cargo")?;
    add_root(&mut roots, Path::new(".."), "/__argonlane/source")?;
    add_root(&mut roots, target, "/__argonlane/target")?;
    roots.sort_by_key(|(from, _)| from.len());
    Ok(roots)
}

/// Cargo has already resolved all target, config and environment flags. Append
/// the maps here so we never parse, re-quote or override those flags.
fn compiler(
    mut args: impl Iterator<Item = OsString>,
    wrapper: Option<OsString>,
    flags: &str,
) -> io::Result<Command> {
    let first = args
        .next()
        .ok_or_else(|| io::Error::other("Missing rustc"))?;
    let mut command = match wrapper {
        Some(next) => {
            let mut cmd = Command::new(next);
            cmd.arg(first);
            cmd
        }
        None => Command::new(first),
    };
    command.args(args);
    // Leave Cargo's compiler version and capability queries alone.
    if command.get_args().any(|arg| arg == "--crate-name") {
        let target = command
            .get_args()
            .any(|arg| arg == "--target" || arg.to_string_lossy().starts_with("--target="));
        let key = if target { TARGET_FLAGS } else { HOST_FLAGS };
        if let Ok(options) = env::var(key) {
            command.args(options.split('\x1f'));
        }
        command.args(flags.split('\x1f'));
    }
    command
        .env_remove(MAP)
        .env_remove(NEXT)
        .env_remove(HOST_FLAGS)
        .env_remove(TARGET_FLAGS);
    Ok(command)
}

fn run(command: &mut Command) -> io::Result<ExitCode> {
    Ok(if command.status()?.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Check the original roots on the machine that knows them, before uploading or hashing.
fn verify(bytes: &[u8], roots: &[(String, &str)]) -> io::Result<()> {
    let binary = String::from_utf8_lossy(bytes)
        .replace('\0', "")
        .replace('\\', "/")
        .to_ascii_lowercase();
    for (prefix, alias) in roots {
        let raw = prefix.replace('\\', "/").to_ascii_lowercase();
        if binary.contains(&format!("{raw}/")) {
            return Err(io::Error::other(format!(
                "Unmapped native build path ({alias})"
            )));
        }
    }
    Ok(())
}

/// Cargo resolves its own flags before the wrapper appends path mappings. Partition
/// its intermediates on both the wrapper revision and the ordered, effective flags.
/// This opaque directory name is a local cache discriminator, not an integrity check.
fn cache_key(source: &[u8], flags: &str) -> String {
    let mut key = DefaultHasher::new();
    source.hash(&mut key);
    flags.hash(&mut key);
    format!("{:016x}", key.finish())
}

/// Expose only the verified bytes at the stable path consumed by Gradle and CI.
/// Re-selecting a warm cache must also restore its library after a different build.
fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if fs::read(path).is_ok_and(|existing| existing == bytes) {
        return Ok(());
    }
    let pending = path.with_extension(format!("{}.tmp", process::id()));
    let mut file = fs::File::create_new(&pending)?;
    let written = file.write_all(bytes);
    drop(file);
    let result = written.and_then(|()| fs::rename(&pending, path));
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

/// Use separate target trees, including independent dependency builds, for the byte check.
fn reproduce(host: &str) -> io::Result<ExitCode> {
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target"));
    let root = target.join("reproducibility").join(format!(
        "{}-{}",
        process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos()
    ));
    let mut first = None;
    for name in ["first", "second"] {
        let dir = root.join(name);
        let result = run(Command::new(env::current_exe()?)
            .arg("build")
            .env("CARGO_TARGET_DIR", &dir))?;
        if result != ExitCode::SUCCESS {
            return Ok(result);
        }
        let bytes = fs::read(dir.join("remapped/release").join(llvm::library(host)))?;
        if first
            .as_ref()
            .is_some_and(|prior: &Vec<u8>| prior != &bytes)
        {
            return Err(io::Error::other(format!(
                "Independent {host} libraries differ. See {}",
                root.display()
            )));
        }
        first = Some(bytes);
    }
    println!("Verified two byte-identical {host} release builds");
    Ok(ExitCode::SUCCESS)
}

/// Compile archive readers only for the host, in a separate locked workspace.
/// A previously extracted SDK needs neither the tool nor its dependency cache.
fn sdk_tool(action: &str) -> io::Result<ExitCode> {
    let test = action == "test-sdk";
    let root = env::current_dir()?
        .parent()
        .ok_or_else(|| io::Error::other("Missing project root"))?
        .to_path_buf();
    if !test {
        if let Some(path) = apple_sdk::first(&root, "sdk")? {
            apple_sdk::validate(&path)?;
            println!("Using {}", path.display());
            return Ok(ExitCode::SUCCESS);
        }
        if apple_sdk::first(&root, "dmg")?.is_none() {
            if action == "prepare-sdk" {
                return Ok(ExitCode::SUCCESS);
            }
            return Err(io::Error::other(
                "Place a trusted Command Line Tools DMG in the project root",
            ));
        }
    }
    let (_, host) = llvm::host()?;
    let mut cargo = Command::new("cargo");
    cargo
        .arg(if test { "test" } else { "run" })
        .args([
            "--locked",
            "--release",
            "--manifest-path",
            "tools/sdk-extractor/Cargo.toml",
            "--target-dir",
            "build/sdk-extractor",
        ])
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            llvm::flags(host, &[])?.join("\x1f"),
        )
        .env("CC", "clang")
        .env("CXX", "clang++")
        .env("AR", "llvm-ar")
        .env("RANLIB", "llvm-ranlib");
    if !test {
        cargo.arg("--").arg(root);
    }
    run(&mut cargo)
}

fn main() -> io::Result<ExitCode> {
    if let Ok(flags) = env::var(MAP) {
        return run(&mut compiler(
            env::args_os().skip(1),
            env::var_os(NEXT),
            &flags,
        )?);
    }
    let mut arguments = env::args().skip(1);
    let action = arguments.next().unwrap_or_else(|| "build".to_owned());
    if matches!(action.as_str(), "extract-sdk" | "prepare-sdk" | "test-sdk") {
        return sdk_tool(&action);
    }
    let (host_id, host) = llvm::host()?;
    if action == "reproduce" {
        return reproduce(host_id);
    }
    if action == "check-all" {
        for (id, _) in llvm::TARGETS {
            let status = run(Command::new(env::current_exe()?).args(["check", id]))?;
            if status != ExitCode::SUCCESS {
                return Ok(status);
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let requested = arguments.next();
    let (id, triple) = llvm::target(requested.as_deref().unwrap_or(host))?;
    if arguments.next().is_some()
        || !matches!(action.as_str(), "test" | "build" | "check" | "debug-test")
    {
        return Err(io::Error::other(
            "Expected build, check, test or debug-test [target]",
        ));
    }
    if action.ends_with("test") && host != triple {
        return Err(io::Error::other("Run tests on the target host"));
    }
    let roots_for_link = if action == "check" {
        vec![]
    } else {
        llvm::roots(id, host_id)?
    };
    let host_flags = llvm::flags(host, &llvm::roots(host_id, host_id)?)?.join("\x1f");
    let target_flags = llvm::flags(triple, &roots_for_link)?.join("\x1f");
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target"));
    // Keep Cargo's unwrapped artifacts separate. Changing RUSTC_WRAPPER alone
    // does not guarantee that previously built dependencies will be recompiled.
    let output = target.join("remapped");
    fs::create_dir_all(&output)?;
    let mut roots = mappings(&output)?;
    for root in &roots_for_link {
        add_root(&mut roots, root, "/__argonlane/sdk")?;
    }
    roots.sort_by_key(|(path, _)| path.len());
    let flags = roots
        .iter()
        .map(|(from, to)| format!("--remap-path-prefix={from}={to}"))
        .collect::<Vec<_>>()
        .join("\x1f");
    // Map the common parent so the cache key never becomes an input to itself.
    let identity = format!(
        "{flags}\x1f{host_flags}\x1f{target_flags}\x1f{}",
        include_str!("llvm.rs")
    );
    let cache = output.join(cache_key(include_bytes!("native_build.rs"), &identity));
    let mut cargo = Command::new("cargo");
    let darwin_library = action == "build" && id.starts_with("macos-");
    if triple.ends_with("-musl") {
        // Cargo also probes supported crate types before invoking the compiler wrapper.
        let key = format!(
            "CARGO_TARGET_{}_RUSTFLAGS",
            triple.replace('-', "_").to_ascii_uppercase()
        );
        let mut options = env::var_os(&key).unwrap_or_default();
        options.push(" -Ctarget-feature=-crt-static");
        cargo.env(key, options);
    }
    if darwin_library {
        cargo.args(["rustc", "--lib", "--release"]);
    } else if action == "debug-test" {
        cargo.arg("test");
    } else {
        cargo.args([&action, "--release"]);
    }
    if id.starts_with("macos-")
        && let Some(sdk) = roots_for_link.first()
    {
        cargo.env("SDKROOT", sdk);
    }
    cargo
        .args(["--locked", "--target", triple])
        .env("CC", "clang")
        .env("CXX", "clang++")
        .env("AR", "llvm-ar")
        .env("RANLIB", "llvm-ranlib")
        .env("SOURCE_DATE_EPOCH", "0")
        .env("CARGO_INCREMENTAL", "0")
        .env(HOST_FLAGS, host_flags)
        .env(TARGET_FLAGS, target_flags)
        .env("CARGO_TARGET_DIR", &cache)
        .env("RUSTC_WRAPPER", env::current_exe()?)
        .env(MAP, flags)
        .env_remove(NEXT);
    if let Some(next) = env::var_os("RUSTC_WRAPPER")
        .or_else(|| env::var_os("CARGO_BUILD_RUSTC_WRAPPER"))
        .filter(|s| !s.is_empty())
    {
        cargo.env(NEXT, next);
    }
    if darwin_library {
        // Only the final cdylib needs an install name. Host executables must never receive it.
        cargo.args([
            "--",
            "-Clink-arg=-Wl,-install_name,@rpath/libargonlane.dylib",
            // Discard debug records before LLD derives the UUID and signs the image.
            "-Clink-arg=-Wl,-S",
        ]);
    }
    let result = run(&mut cargo)?;
    if result == ExitCode::SUCCESS && action == "build" {
        let library = llvm::library(id);
        let bytes = fs::read(cache.join(triple).join("release").join(library))?;
        llvm::validate(id, &bytes)?;
        verify(&bytes, &roots)?;
        let release = if requested.is_some() {
            output.join("cross").join(id)
        } else {
            output.join("release")
        };
        fs::create_dir_all(&release)?;
        publish(&release.join(library), &bytes)?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_identity_tracks_the_helper_and_ordered_mappings() {
        let flags = "--remap-path-prefix=/private=/a\x1f--remap-path-prefix=/private/src=/b";
        let key = cache_key(b"first", flags);
        assert_eq!(key, cache_key(b"first", flags));
        assert_ne!(key, cache_key(b"second", flags));
        assert_ne!(key, cache_key(b"first", &flags.replace("/a", "/c")));
        assert_ne!(
            key,
            cache_key(
                b"first",
                &flags.split('\x1f').rev().collect::<Vec<_>>().join("\x1f")
            )
        );
        assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn preserves_wrappers_flags_and_argument_boundaries() {
        let args = [
            "rustc",
            "--crate-name",
            "argonlane",
            "-C",
            "link-arg=some path",
        ];
        let command = compiler(
            args.into_iter().map(Into::into),
            Some("cache".into()),
            "--remap-path-prefix=/with spaces=/src\x1f--remap-path-prefix=/work=/build",
        )
        .unwrap();
        assert_eq!(command.get_program(), "cache");
        assert!(command.get_args().eq(args.into_iter().chain([
            "--remap-path-prefix=/with spaces=/src",
            "--remap-path-prefix=/work=/build"
        ])));
        let query = compiler(
            ["rustc", "-vV"].into_iter().map(Into::into),
            None,
            "ignored",
        )
        .unwrap();
        assert_eq!(query.get_program(), "rustc");
        assert!(query.get_args().eq(["-vV"]));
    }

    #[test]
    fn rejects_unmapped_roots_without_logging_them() {
        let roots = [
            (r"C:\Custom Build\abc".to_owned(), "/__argonlane/source"),
            ("/opt/build".to_owned(), "/__argonlane/target"),
        ];
        for sample in [
            "C:/custom build/abc/file.rs",
            r"C:\Custom Build\abc\src\lib.rs",
            "/opt/build/main.rs",
        ] {
            let error = verify(sample.as_bytes(), &roots).unwrap_err();
            assert!(!error.to_string().contains(sample));
        }
        let wide: Vec<u8> = "/opt/build/lib.rs"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(verify(&wide, &roots).is_err());
        verify(
            b"/opt/builder\0/__argonlane/source/src/lib.rs\0/rustc/abc",
            &roots,
        )
        .unwrap();
    }
}
