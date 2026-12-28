# Building all ten targets on one machine

[Contributing](../CONTRIBUTING.md#building-from-source) | [API guide](API.md)

Use **one host** with stable Rust standard libraries for all ten targets, Clang, LLD, LLVM archive tools and target SDKs. The checked-in driver calls Cargo and rustc directly. Rustc compiles the Rust code through LLVM. Windows targets use the MSVC ABI with LLVM's `lld-link`. ELF and Mach-O targets use the Clang driver and LLD. No GCC, GNU assembler, GNU linker, MinGW Rust target, Zig or cross-build wrapper is required. The Linux `-gnu` suffix identifies the glibc ABI. Runtime libraries such as glibc and libgcc_s can still be part of that platform's ABI.

Install the standard libraries with Rustup on an appropriate build host. A host rustc supplied by a distribution must provide compatible target libraries for every requested platform.

```sh
rustup target add x86_64-pc-windows-msvc aarch64-pc-windows-msvc x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-unknown-freebsd aarch64-unknown-freebsd x86_64-apple-darwin aarch64-apple-darwin
./gradlew :argonlane-native:checkAllTargets
```

The check compiles dependencies and checks Rust code. Linking also needs the target's startup objects, runtime and system libraries. Supply absolute paths through the following environment variables. Native builds normally use the host SDK. On Windows and macOS the installed SDK can also cover the other architecture.

| Target | Gradle task under `:argonlane-native:` | System library input |
| --- | --- | --- |
| Windows x64 | `crossWindowsX64` | `ARGONLANE_SYSROOT_WINDOWS_X64` |
| Windows ARM64 | `crossWindowsArm64` | `ARGONLANE_SYSROOT_WINDOWS_ARM64` |
| Linux glibc x64 | `crossLinuxX64` | `ARGONLANE_SYSROOT_LINUX_X64` |
| Linux glibc ARM64 | `crossLinuxArm64` | `ARGONLANE_SYSROOT_LINUX_ARM64` |
| Linux musl x64 | `crossLinuxMuslX64` | `ARGONLANE_SYSROOT_LINUX_MUSL_X64` |
| Linux musl ARM64 | `crossLinuxMuslArm64` | `ARGONLANE_SYSROOT_LINUX_MUSL_ARM64` |
| FreeBSD x64 | `crossFreebsdX64` | `ARGONLANE_SYSROOT_FREEBSD_X64` |
| FreeBSD ARM64 | `crossFreebsdArm64` | `ARGONLANE_SYSROOT_FREEBSD_ARM64` |
| macOS x64 | `crossMacosX64` | `ARGONLANE_MACOS_SDK` or `ARGONLANE_SYSROOT_MACOS_X64` |
| macOS ARM64 | `crossMacosArm64` | `ARGONLANE_MACOS_SDK` or `ARGONLANE_SYSROOT_MACOS_ARM64` |

- Windows inputs are path lists of architecture-specific MSVC CRT, Windows SDK UM and UCRT library directories. Use the host's path separator. The default Rust ABI uses dynamic CRT import libraries. If providing static CRT libraries, use the matching Cargo target flags, for example `CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS=-Ctarget-feature=+crt-static`. These flags are optional and change the resulting binary.
- Linux glibc inputs are complete glibc development sysroots with the target loader, libc, startup objects, unwind libraries and compiler support libraries. FreeBSD inputs are matching development sysroots from the base distribution. Keep the target layout and library links intact.
- macOS needs an authorized Xcode or Command Line Tools SDK and LLVM with `ld64.lld`. The architecture-specific override takes precedence over `ARGONLANE_MACOS_SDK`, then the first local `.sdk` directory in the repository root. A Mac can also use the system SDK.

## Preparing the macOS SDK from a DMG

Place a trusted Apple Command Line Tools `.dmg` in the repository root. Both macOS cross-link tasks share one preparation step. Run it separately with `./gradlew :argonlane-native:extractMacosSdk`. No external archive utilities are required.

On first extraction Cargo builds the host-only Rust reader in `argonlane-native/tools/sdk-extractor` using its own lockfile. For an offline build, first cache its dependencies with `cargo fetch --locked --manifest-path argonlane-native/tools/sdk-extractor/Cargo.toml`. An existing SDK skips the extractor build entirely. Run its tests with `./gradlew :argonlane-native:testSdkExtractor` on any build host without an Apple image.

The Rust helper reuses the first root-level `.sdk` directory. If none exists, it reads the first root-level `.dmg` and chooses the highest numbered macOS SDK inside it. Both searches use filename order and case-insensitive extensions. To switch versions, move the existing SDK out of the root and leave the desired image there, or set an explicit SDK path.

The extractor reads the Apple package without mounting it or executing the installer. It uses temporary disk storage for the filesystem and installer, then streams the PBZX payload one block at a time. It stages a versioned linker SDK containing the settings and the five linker stubs for libSystem, libc, libm, libiconv and its libcharset re-export. If an older minimal SDK lacks libiconv.tbd or libcharset.1.tbd, move it outside the repository and rerun the extractor with the original DMG. Aliases become ordinary files so Windows does not need symlink privileges. Use a complete SDK for unrelated Apple development. Git ignores root-level DMGs and SDKs. Supply these files in accordance with their licenses. The build never downloads or packages the SDK.

## Linux musl

Use separate Alpine development sysroots for x86_64 and aarch64. Include the matching musl loader, `musl-dev`, unwind runtime and linker names (`libc.so` and `libgcc_s.so`), and startup objects. If your SDK omits `crtbeginS.o` and `crtendS.o`, the matching Rust target ships these in `lib/rustlib/<triple>/lib/self-contained` under the Rust sysroot. Keep the target's library links intact or materialize the linked files when extracting on Windows.

The driver disables static CRT linking for these shared libraries. It still uses Clang and LLD. At runtime, use a musl JVM with `libgcc` installed. ArgonLane checks the interpreter in `/proc/self/maps` first. If that check is inconclusive and `java.home` is set, it reads `LIBC` from the JDK release file. GraalVM Native Image executables can run without `java.home`. Without either signal ArgonLane selects the glibc resource path. CI builds and tests each musl architecture on Alpine and runs the packaged JVM tests there as well.

## Building the local bundle

```sh
./gradlew :argonlane-native:crossAll
./gradlew -Pcross build prepareKotlinIdeaImport preparePlatformTests
./gradlew -Pcross :argonlane-consumers:check
```

The first command stages the native files and SHA-256 manifest under `argonlane-native/build/cross/native-bundle`. The second command also builds that bundle automatically, packages all ten binaries in the core JAR and verifies the payload. Use `gradlew.bat` on Windows. Tests execute on the host. The native CI matrix still executes each target on its corresponding OS and architecture. Local cross-builds are separate from `-Puniversal` and cannot replace the CI attestation required for Central.

## Reproducibility

Run `./gradlew :argonlane-native:checkReproducible` to compare the complete host library bytes from two independent target directories. CI also runs this check on each architecture. Use identical Rust and LLVM versions, SDK contents, dependency lockfile, build flags and deployment target. Keep compiler paths on PATH consistent and use clean builds when changing a linker or SDK in place. Windows release binaries omit external debug references and use a zero PE timestamp. ELF builds use content-derived build IDs. Mach-O LLD uses a content-derived UUID. The build sets a fixed source date epoch, disables incremental compilation and remaps local source paths. Reproducibility here means repeated native builds with the same inputs. Different compiler versions, sysroots and architectures need independent checks.
