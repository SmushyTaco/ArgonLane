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

//! SDK discovery shared by the dependency-free driver and the build-only extractor.
use std::{
    fs, io,
    path::{Path, PathBuf},
};
pub const STUBS: [&str; 5] = [
    "libSystem.tbd",
    "libc.tbd",
    "libm.tbd",
    "libiconv.tbd",
    "libcharset.1.tbd",
];

/// Stable first match even on filesystems with arbitrary directory ordering.
pub fn first(root: &Path, extension: &str) -> io::Result<Option<PathBuf>> {
    let mut paths = Vec::new();
    for item in fs::read_dir(root)? {
        let path = item?.path();
        if path
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case(extension))
            && if extension == "sdk" {
                path.is_dir()
            } else {
                path.is_file()
            }
        {
            paths.push(path);
        }
    }
    Ok(paths.into_iter().min())
}

pub fn validate(sdk: &Path) -> io::Result<()> {
    for stub in STUBS {
        let path = sdk.join("usr/lib").join(stub);
        if !path.is_file() || fs::metadata(&path)?.len() == 0 {
            return Err(io::Error::other(format!(
                "Incomplete SDK: missing {}. Move the incomplete SDK outside the project and retry extraction.",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs::File, process};
    #[test]
    fn first_match_uses_extension_and_ignores_wrong_types() {
        let dir = env::temp_dir().join(format!("argonlane-sdk-test-{}", process::id()));
        fs::create_dir(&dir).unwrap();
        for name in ["b.dmg", "a.DMG", "file.sdk"] {
            File::create_new(dir.join(name)).unwrap();
        }
        for name in ["1.dmg", "my-version.sdk", "other.SDK"] {
            fs::create_dir(dir.join(name)).unwrap();
        }
        assert_eq!(
            first(&dir, "sdk").unwrap(),
            Some(dir.join("my-version.sdk"))
        );
        assert_eq!(first(&dir, "dmg").unwrap(), Some(dir.join("a.DMG")));
        assert!(validate(&dir.join("my-version.sdk")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
