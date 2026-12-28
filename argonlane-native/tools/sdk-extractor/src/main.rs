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

//! Host-only DMG reader. Stage only the linker inputs and never execute an installer.
#![forbid(unsafe_code)]
#[path = "../../apple_sdk.rs"]
mod apple_sdk;
use apple_sdk::{STUBS, first, validate};
use dpp::{DmgPipeline, ExtractMode, FsEntryKind, Limits, pbzx::PbzxReader};
use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    str,
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MIB: u64 = 1024 * 1024;
const MAX_PAYLOAD: u64 = 4096 * MIB;
const MAX_BLOCK: u64 = 64 * MIB;
const MAX_PACKAGE: u64 = 2048 * MIB;

/// Bound both sides of each PBZX block before the streaming decoder allocates it.
/// Seeking across compressed bytes avoids decoding the older SDK candidates.
fn payload(mut input: impl Read + Seek) -> Result<impl Read> {
    let end = input.seek(SeekFrom::End(0))?;
    input.rewind()?;
    let mut header = [0; 12];
    input.read_exact(&mut header)?;
    if !header.starts_with(b"pbzx") {
        return Err("Expected a PBZX SDK payload".into());
    }
    let mut offset = 12;
    let mut total = 0;
    while offset < end {
        let mut block = [0; 16];
        input.read_exact(&mut block)?;
        let size = u64::from_be_bytes(block[..8].try_into()?);
        let stored = u64::from_be_bytes(block[8..].try_into()?);
        if size == 0 && stored == 0 && end - offset == 16 {
            break;
        }
        if !(1..=MAX_BLOCK).contains(&size)
            || !(1..=MAX_BLOCK).contains(&stored)
            || stored > end - offset - 16
        {
            return Err("Invalid PBZX block length".into());
        }
        total += size;
        if total > MAX_PAYLOAD {
            return Err("SDK payload exceeds the extraction limit".into());
        }
        offset += 16 + stored;
        input.seek(SeekFrom::Start(offset))?;
    }
    input.rewind()?;
    Ok(BufReader::new(
        PbzxReader::new(input)?.into_stream().take(total),
    ))
}

fn octal(field: &[u8]) -> io::Result<usize> {
    usize::from_str_radix(str::from_utf8(field).map_err(io::Error::other)?, 8)
        .map_err(io::Error::other)
}

/// Read an old ASCII CPIO header, including its terminating NUL.
fn entry(input: &mut impl Read) -> io::Result<(String, usize, usize)> {
    let mut header = [0; 76];
    input.read_exact(&mut header)?;
    let len = octal(&header[59..65])?;
    if !header.starts_with(b"070707") || !(1..=8192).contains(&len) {
        return Err(io::Error::other("Invalid SDK CPIO record"));
    }
    let mut name = vec![0; len];
    input.read_exact(&mut name)?;
    if name.pop() != Some(0) {
        return Err(io::Error::other("Unterminated SDK name"));
    }
    Ok((
        String::from_utf8(name).map_err(io::Error::other)?,
        octal(&header[18..24])? >> 12,
        octal(&header[65..76])?,
    ))
}

fn version(name: &str) -> Option<Vec<u32>> {
    let digits = name.strip_prefix("MacOSX")?.strip_suffix(".sdk")?;
    if digits.is_empty() {
        return Some(vec![]);
    }
    if !digits.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return None;
    }
    digits.split('.').map(|n| n.parse().ok()).collect()
}

fn sdk_name(input: &mut impl Read) -> io::Result<Option<String>> {
    loop {
        let (path, kind, len) = entry(input)?;
        if path == "TRAILER!!!" {
            return Ok(None);
        }
        if kind == 4
            && let Some(name) = path.rsplit('/').next()
            && version(name).is_some()
        {
            return Ok(Some(name.to_owned()));
        }
        io::copy(&mut input.take(len as u64), &mut io::sink())?;
    }
}

type Stubs = BTreeMap<String, (usize, Vec<u8>)>;

/// Resolve relative aliases in memory. No host filesystem links are followed.
fn resolve<'a>(files: &'a Stubs, mut name: &'a str) -> io::Result<&'a [u8]> {
    for _ in 0..files.len() {
        match files.get(name) {
            Some((8, data)) if !data.is_empty() => return Ok(data),
            Some((10, target)) => {
                name = str::from_utf8(target)
                    .map_err(io::Error::other)?
                    .trim_start_matches("./")
            }
            _ => break,
        }
    }
    Err(io::Error::other(format!(
        "Missing or cyclic SDK stub {name}"
    )))
}

fn extract(input: &mut impl Read, name: &str, out: &Path) -> io::Result<()> {
    let prefix = format!("/{name}/");
    let mut stubs = Stubs::new();
    let mut remaining = 64 * MIB as usize;
    fs::create_dir_all(out.join("usr/lib"))?;
    loop {
        let (path, kind, len) = entry(input)?;
        if path == "TRAILER!!!" {
            break;
        }
        let relative = path.split_once(&prefix).map_or("", |(_, tail)| tail);
        let stub = relative
            .strip_prefix("usr/lib/")
            .filter(|s| !s.contains('/') && s.ends_with(".tbd"));
        let settings = matches!(relative, "SDKSettings.json" | "SDKSettings.plist") && kind == 8;
        if (settings || stub.is_some()) && matches!(kind, 8 | 10) && len <= 32 * 1024 * 1024 {
            remaining = remaining
                .checked_sub(len)
                .ok_or_else(|| io::Error::other("SDK metadata exceeds the extraction limit"))?;
            let mut data = vec![0; len];
            input.read_exact(&mut data)?;
            if let Some(key) = stub {
                stubs.insert(key.to_string(), (kind, data));
            } else {
                fs::write(out.join(relative), data)?;
            }
        } else {
            io::copy(&mut input.take(len as u64), &mut io::sink())?;
        }
    }
    for stub in STUBS {
        fs::write(out.join("usr/lib").join(stub), resolve(&stubs, stub)?)?;
    }
    validate(out)
}

/// Keep the disk image and package disk-backed and spool only SDK components.
/// The package may contain several versions, aliases and removal scripts.
fn from_image(root: &Path, dmg: &Path) -> Result<PathBuf> {
    let limits = Limits::default()
        .with_in_memory(Some(64 * MIB))
        .with_output(Some(8 * 1024 * MIB));
    let mut pipeline = DmgPipeline::open_with_limits(dmg, limits)?;
    let mut volume = pipeline.open_filesystem_with_mode(ExtractMode::TempFile)?;
    let installer = volume
        .walk()?
        .into_iter()
        .filter(|e| matches!(e.entry.kind, FsEntryKind::File) && e.path.ends_with(".pkg"))
        .min_by_key(|e| (e.path.matches('/').count(), e.path.clone()))
        .ok_or("No installer package in Command Line Tools DMG")?;
    if installer.entry.size > MAX_PACKAGE {
        return Err("Installer exceeds the extraction limit".into());
    }
    let mut pkg = volume.open_pkg_streaming(&installer.path)?;
    drop(volume);
    let mut best = None;
    for component in pkg.components() {
        let lower = component.to_ascii_lowercase();
        if !lower.contains("sdk") || lower.contains("remove") {
            continue;
        }
        let Some(data) = pkg
            .xar()
            .find(&format!("{component}/Payload"))
            .and_then(|f| f.data.as_ref())
        else {
            continue;
        };
        if data.size < 1024 {
            continue;
        }
        if data.size > MAX_PACKAGE {
            return Err("SDK component exceeds the extraction limit".into());
        }
        let mut file = tempfile::tempfile()?;
        {
            let mut writer = BufWriter::new(&mut file);
            pkg.payload_to(&component, &mut writer)?;
            writer.flush()?;
        }
        let Some(name) = sdk_name(&mut payload(BufReader::new(&mut file))?)? else {
            continue;
        };
        let number = version(&name).ok_or("Malformed SDK version")?;
        if best.as_ref().is_none_or(|(v, _, _)| &number > v) {
            best = Some((number, name, file));
        }
    }
    let (_, name, file) = best.ok_or("No macOS SDK payload in installer")?;
    let staging = tempfile::Builder::new()
        .prefix(".argonlane-sdk-")
        .tempdir_in(root)?;
    let dest = root.join(&name);
    extract(&mut payload(BufReader::new(file))?, &name, staging.path())?;
    if dest.try_exists()? {
        return Err("SDK destination already exists".into());
    }
    fs::rename(staging.path(), &dest)?;
    Ok(dest)
}

fn prepare(root: &Path) -> Result<PathBuf> {
    if let Some(sdk) = first(root, "sdk")? {
        validate(&sdk)?;
        return Ok(sdk);
    }
    let image =
        first(root, "dmg")?.ok_or("Place a trusted Command Line Tools DMG in the project root")?;
    println!("Extracting linker SDK from {}", image.display());
    from_image(root, &image)
}

fn main() -> Result<()> {
    let root = PathBuf::from(env::args_os().nth(1).ok_or("Expected the project root")?);
    let sdk = prepare(&root)?;
    println!("Using {}", sdk.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, io::Cursor, process};

    fn record(data: &mut Vec<u8>, mode: u32, name: &str, value: &[u8]) {
        let mut header = [b'0'; 76];
        header[..6].copy_from_slice(b"070707");
        header[18..24].copy_from_slice(format!("{mode:06o}").as_bytes());
        header[59..65].copy_from_slice(format!("{:06o}", name.len() + 1).as_bytes());
        header[65..].copy_from_slice(format!("{:011o}", value.len()).as_bytes());
        data.extend(header);
        data.extend(name.as_bytes());
        data.push(0);
        data.extend(value);
    }

    #[test]
    fn reads_sdk_across_block_boundaries_and_materializes_aliases() -> io::Result<()> {
        let mut cpio = vec![];
        let sdk = "./SDKs/MacOSX98.5.sdk";
        record(&mut cpio, 0o40755, sdk, b"");
        for (file, mode, content) in [
            ("libc.tbd", 0o120777, "libSystem.tbd"),
            ("libm.tbd", 0o120777, "libSystem.tbd"),
            ("libiconv.tbd", 0o120777, "libiconv.2.tbd"),
            ("libiconv.2.tbd", 0o100644, "stub contents"),
            ("libcharset.1.tbd", 0o100644, "stub contents"),
            ("libSystem.tbd", 0o120777, "libSystem.B.tbd"),
            ("libSystem.B.tbd", 0o100644, "stub contents"),
        ] {
            record(
                &mut cpio,
                mode,
                &format!("{sdk}/usr/lib/{file}"),
                content.as_bytes(),
            );
        }
        record(
            &mut cpio,
            0o100644,
            &format!("{sdk}/../unwanted"),
            b"ignored",
        );
        record(&mut cpio, 0, "TRAILER!!!", b"");
        let dir = env::temp_dir().join(format!("argonlane-pbzx-test-{}", process::id()));
        fs::create_dir(&dir)?;
        let archive = dir.join("Payload");
        let mut bytes = b"pbzx".to_vec();
        bytes.extend(64_u64.to_be_bytes());
        for chunk in cpio.chunks(64) {
            let size = (chunk.len() as u64).to_be_bytes();
            bytes.extend(size);
            bytes.extend(size);
            bytes.extend(chunk);
        }
        fs::write(&archive, bytes)?;
        let mut reader =
            payload(File::open(&archive)?).map_err(|e| io::Error::other(e.to_string()))?;
        let name = sdk_name(&mut reader)?.unwrap();
        assert_eq!(name, "MacOSX98.5.sdk");
        let out = dir.join(&name);
        extract(&mut reader, &name, &out)?;
        drop(reader);
        for stub in STUBS {
            let path = out.join("usr/lib").join(stub);
            assert!(!path.is_symlink());
            assert_eq!(fs::read(path)?, b"stub contents");
        }
        assert!(!dir.join("unwanted").exists());
        assert!(entry(&mut Cursor::new([0; 76])).is_err());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn versions_are_numeric_and_safe() {
        assert!(version("MacOSX29.10.sdk") > version("MacOSX29.3.sdk"));
        assert!(version("MacOSX.sdk").is_some());
        for bad in [
            "../MacOSX27.sdk",
            "MacOSX..sdk",
            "MacOSX27/evil.sdk",
            "iPhoneOS.sdk",
        ] {
            assert!(version(bad).is_none());
        }
    }
    #[test]
    fn aliases_are_bounded_and_local() {
        let mut files = Stubs::new();
        files.insert("libm.tbd".into(), (10, b"libSystem.tbd".to_vec()));
        files.insert("libSystem.tbd".into(), (8, b"valid".to_vec()));
        assert_eq!(resolve(&files, "libm.tbd").unwrap(), b"valid");
        for target in ["libm.tbd", "../../outside.tbd"] {
            files.insert("libSystem.tbd".into(), (10, target.as_bytes().to_vec()));
            assert!(resolve(&files, "libm.tbd").is_err());
        }
    }
    #[test]
    fn rejects_oversized_or_truncated_payloads() {
        for (size, stored) in [(MAX_BLOCK + 1, 1), (1, MAX_BLOCK + 1), (64, 2), (0, 1)] {
            let mut data = b"pbzx".to_vec();
            data.extend(64_u64.to_be_bytes());
            data.extend(size.to_be_bytes());
            data.extend(stored.to_be_bytes());
            data.push(0);
            assert!(payload(Cursor::new(data)).is_err());
        }
    }

    #[test]
    fn reuses_sdk_without_reading_dmg_and_leaves_no_partial_sdk_on_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("a.dmg"), b"not an image")?;
        assert!(prepare(root.path()).is_err());
        assert!(first(root.path(), "sdk")?.is_none());
        let sdk = root.path().join("alternate-name.sdk");
        fs::create_dir_all(sdk.join("usr/lib"))?;
        for stub in STUBS {
            fs::write(sdk.join("usr/lib").join(stub), b"fixture")?;
        }
        assert_eq!(prepare(root.path())?, sdk);
        Ok(())
    }
}
