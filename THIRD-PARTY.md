# Native dependencies

ArgonLane bundles the following Rust crates under their Apache-2.0 license option. The Apache license is distributed with the library. The exact dependency graph and checksums are recorded in argonlane-native/Cargo.lock.

- [argon2 0.6.0](https://crates.io/crates/argon2/0.6.0)
- [base64ct 1.8.3](https://crates.io/crates/base64ct/1.8.3)
- [blake2 0.11.0](https://crates.io/crates/blake2/0.11.0)
- [block-buffer 0.12.3](https://crates.io/crates/block-buffer/0.12.3)
- [cmov 0.5.4](https://crates.io/crates/cmov/0.5.4)
- [cpufeatures 0.3.2](https://crates.io/crates/cpufeatures/0.3.2)
- [crossbeam-deque 0.8.8](https://crates.io/crates/crossbeam-deque/0.8.8)
- [crossbeam-epoch 0.9.21](https://crates.io/crates/crossbeam-epoch/0.9.21)
- [crossbeam-utils 0.8.23](https://crates.io/crates/crossbeam-utils/0.8.23)
- [crypto-common 0.2.2](https://crates.io/crates/crypto-common/0.2.2)
- [ctutils 0.4.9](https://crates.io/crates/ctutils/0.4.9)
- [digest 0.11.3](https://crates.io/crates/digest/0.11.3)
- [either 1.19.0](https://crates.io/crates/either/1.19.0)
- [hybrid-array 0.4.16](https://crates.io/crates/hybrid-array/0.4.16)
- [libc 0.2.192](https://crates.io/crates/libc/0.2.192)
- [rayon 1.12.0](https://crates.io/crates/rayon/1.12.0)
- [rayon-core 1.13.0](https://crates.io/crates/rayon-core/1.13.0)
- [typenum 1.20.1](https://crates.io/crates/typenum/1.20.1)
- [zeroize 1.9.2](https://crates.io/crates/zeroize/1.9.2)

## Build-only SDK extractor

The [SDK extractor](argonlane-native/tools/sdk-extractor/Cargo.toml) uses [dpp](https://crates.io/crates/dpp) for Apple disk images and packages and [tempfile](https://crates.io/crates/tempfile) for temporary storage. Its [lockfile](argonlane-native/tools/sdk-extractor/Cargo.lock) records the separate build-time dependency graph. The runtime artifacts contain neither this tool nor its archive readers or Apple SDK files.
