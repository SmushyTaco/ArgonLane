# Contributing

Thank you for your interest in contributing! We welcome bug reports, fixes,
documentation improvements, and new features.

Please read the following before submitting a contribution.

---

## Contributor License Agreement (CLA)

This project requires a **Contributor License Agreement (CLA)** for all
contributions.

### Individual Contributors

If you are contributing as an individual, you must sign the
**Individual Contributor License Agreement (ICLA)**:

- [ICLA.md](./ICLA.md)

The ICLA is signed **once** and applies to **all current and future
contributions**. A CLA check will run automatically on your first pull request.

### Contributions on Behalf of a Company

If you are contributing on behalf of an employer or other legal entity, your
company must have a signed **Corporate Contributor License Agreement (CCLA)**
on file:

- [CCLA.md](./CCLA.md)

A CCLA is signed **once per company** and covers all authorized contributors
from that company. If a contribution appears to be made on behalf of a company,
you may be asked to confirm this before the pull request is merged.

---

## How CLA Checks Work

This repository uses an automated CLA check:

- If you have not yet signed the required CLA, the check will fail
- You will be prompted to review and agree to the CLA
- Pull requests cannot be merged until the CLA check passes

Once signed, you will not be asked again.

---

## Submitting Contributions

1. Fork the repository
2. Create a new branch for your change
3. Make your changes with clear commit messages
4. Open a pull request describing your changes

By submitting a contribution, you confirm that you have the right to submit it
under the terms of the applicable CLA.

---

## Questions

If you are unsure whether your contribution is individual or company-sponsored,
or if you have questions about the CLA process, feel free to ask in your pull
request or open an issue.

We’re happy to help.

## Building from source

Install Adoptium Temurin 25 and a current stable Rust toolchain with Cargo, Clang and the LLVM suite including LLD, llvm-ar and llvm-ranlib. On Windows use the MSVC Rust toolchain and install the Windows SDK and Visual C++ runtime libraries. On macOS place LLVM Clang and ld64.lld on PATH. The Gradle wrapper and version catalog select Gradle, Kotlin, the daemon JVM and Java toolchains. Update both daemon criteria files with `./gradlew updateDaemonJvm` following a change to `gradleJava`.

1. Open the repository root in IntelliJ IDEA. The included consumer build resolves the staged publications. `prepareKotlinIdeaImport` stages them on import.
2. Run `./gradlew applyLicenses` after adding source files. Yumi also applies the header during local assembly. CI verifies the existing headers.
3. Run `cargo fmt --manifest-path argonlane-native/Cargo.toml --check` and `./gradlew build prepareKotlinIdeaImport preparePlatformTests`. This checks the host native bridge, Java and Kotlin API baselines, JUnit tests, [all five examples](examples/README.md) including the packaged Boot archive, and generated documentation. The Java and Rust tests both check derivation error codes against `argonlane-native/tests/fixtures/argonlane-status.txt`. Update this test-only contract alongside both mappings when intentionally changing the native ABI. Unknown codes must retain Java's generic `NATIVE_CALL` classification.
4. Run `./gradlew :argonlane-consumers:check` after staging. All six clients use staged Maven artifacts with composite substitution disabled. The Spring clients exercise authentication and migration through the starter on the class path and module path. Keep the modular client free of explicit logging dependencies and extra module resolution flags so it detects missing runtime requirements.
5. For intentional public API changes, review and commit the results of `./gradlew updateJavaApi :argonlane-kotlin:updateKotlinAbi`. Keep public Javadoc, KDoc, JSpecify and the [API guide](docs/API.md) in sync. Keep the Rust dependency notices and ABI status mapping in sync with Cargo.lock.

For host builds Gradle invokes Cargo with the current environment even when reusing the configuration cache. Cargo decides whether the compiler, flags, profile or source files require a rebuild. The local target directory stays under `argonlane-native/build/cargo`. Universal packaging continues to consume the verified CI bundle.

Gradle and all ten native CI targets compile `argonlane-native/tools/native_build.rs` with the host Rust compiler. This build-only helper invokes locked release builds in a separate `remapped` target directory. It appends `--remap-path-prefix` arguments after Cargo resolves compiler flags and forwards an existing wrapper supplied through the environment. The tool replaces checkout, Cargo, home, temporary and target roots with virtual paths under `/__argonlane`. Run `./gradlew :argonlane-native:packageNatives` for the host payload. An ordinary `cargo build` does not apply the packaging rules.

Each Cargo cache directory under `remapped` is keyed by the helper source and the exact ordered remapping flags. Changing either selects a different directory, including when an original source root moves. The local key distinguishes cached builds and has no role in release integrity. The helper reads the selected binary, checks the original prefixes and publishes the verified bytes to `remapped/release` even when switching back to a previously used cache. Run `./gradlew :argonlane-native:clean` to reclaim old host caches. `checkReleaseJars` also checks common home and runner paths in the packaged libraries. Paths already compiled into third-party toolchains and linker-generated metadata can be outside rustc's control. These checks do not imply byte-for-byte reproducibility. The helper and its tests stay outside published artifacts.

Run `node --test .github/native-cache.test.mjs` from the repository root to exercise the host build. The suite varies and then removes the release optimization override, checks configuration reuse and compares each packaged library against Cargo's output and the SHA-256 manifest. A temporary dependency-free crate also tests unchanged, changed and restored rules, a revised helper and a fresh build using an embedded source marker. Run it separately from other builds using this directory.

Run `node --test .github/docs.test.mjs` to check local Markdown links and section anchors.

### Native ABI revision

[abi.txt](argonlane-native/src/abi.txt) is the single source for the private Java–Rust bridge revision. Use a positive decimal integer within the signed 32-bit range, without leading zeros. Rust includes it at compile time. Gradle generates the Java constant and uses the same revision for packaging and release checks.

Advance the revision when changes make the bridge incompatible, independently of the Maven version. Rebuild all ten targets with `./gradlew -Pcross build` and use matching Java and native artifacts.

### Cross-compilation

See [Building all ten targets on one machine](docs/cross-compilation.md) for SDK setup, target libraries, reproducibility and local bundle verification.

### Flight Recorder tests

Run `./gradlew :argonlane:test :argonlane:checkJfr :argonlane:checkWithoutJfr` to exercise the recording profile, validate event fields and run the same workload with only `java.base` visible. The recording is written to `argonlane/build/reports/jfr/argonlane.jfr`. The build runs these checks automatically.

The GraalVM jobs use the packaged core JAR and test classes from `preparePlatformTests`. All four platforms verify JVM recordings. Linux and macOS also verify recordings produced by a native executable. The Windows native executable runs the workload without recording. Keep the smoke workload independent of JFR so it can also test optional linkage.

### Benchmarks

See the [benchmark guide](docs/benchmarks.md) for JMH commands, allocation profiling and paired workload comparisons.

### Provider signing

On runtimes enforcing [Oracle JCE provider authentication](https://docs.oracle.com/en/java/javase/25/security/howtoimplaprovider.html), KDF and SecretKeyFactory require a provider signed with an accepted code-signing certificate. The ordinary developer build produces an unsigned JCA JAR. The core API, Kotlin bindings and Spring integrations have no dependency on the JCA provider.

Central publication requires exactly one explicit mode. Omission, conflicting flags and false values fail. Use `-PsignJce` when distributing a signed provider. Use `-PunsignedJce` only to intentionally distribute the unsigned provider with the Oracle limitation disclosed. Neither mode changes the Central OpenPGP requirement. Running `bash .github/check-jce-mode.sh` exercises the decision without publishing.

For a signed distribution, set `ARGONLANE_ORACLE_JAVA_HOME` to Oracle JDK 25. Run `./gradlew -Puniversal -PsignJce :argonlane-jca:verifySignedJceProvider` as a release rehearsal. Central publication runs this check automatically in signed mode. The check requires the staged provider and core, verifies their runtime locations, and compares KDF and SecretKeyFactory output to the direct API for each variant. Compilation and ordinary tests continue to use Temurin.

With an approved PKCS12 signing identity outside the checkout, set `ARGONLANE_JCE_KEYSTORE` to its path, `ARGONLANE_JCE_ALIAS` to the signing alias, and supply `ARGONLANE_JCE_PASSWORD` through a secret environment variable. The key and store must use the same password. Import the independently authenticated JCE trust anchor into that store as a separate trusted certificate entry named `jce-ca` or specify its alias with `ARGONLANE_JCE_CA_ALIAS`. Verify its fingerprint independently before trusting it. Add `-PsignJce` to every Gradle invocation that builds a provider intended for this distribution. The build runs `jarsigner -verify -strict`, checks the expected signer of every payload entry and validates the certificate path against that anchor. Local staging checks byte equality and verifies the staged provider again. Central publication with `-PsignJce` requires this staging step. Chain validation is offline, so check revocation separately. The verification tests create disposable local certificates and need no release keys. Verify it on each enforcing JVM before claiming compatibility. A self-signed test certificate and detached Maven signatures do not confer JCE trust.

## Releases

Run `./gradlew verifyPlatformInventory` to compare the staged platform test JARs against Gradle's resolved components. The advisory job uses `./gradlew advisoryInputs` to generate the expected graph list and counts in `build/advisories/manifest.json`, including the root JUnit console. After generating locked Cargo metadata as in the workflow, run `node --test .github/advisories.test.mjs` for offline fixture coverage. The live scan is a separate step.

1. Review all native, packaged JVM, consumer and Native Image results for the exact commit. Download the `argonlane-native-bundle` workflow artifact for that commit and extract its ten platform directories (each with a binary and `rustc.txt`) and `SHA256SUMS` directly into `native-bundle/`. On the default branch or a release tag, the attestation job requires a successful dependency advisory scan in the same workflow run as the platform checks. Weekly and manual rescans remain available. Use an authenticated GitHub CLI with `gh attestation verify --source-digest` support. From a clean checkout run `./gradlew :argonlane-native:verifyNativeProvenance`. Central publishing also enforces this check. The signed manifest binds the target paths, binaries and compiler reports to the release workflow and HEAD. Only use artifacts from trusted builds. Do not mix binaries across commits.
2. Run `./gradlew -Puniversal build prepareKotlinIdeaImport preparePlatformTests` and `./gradlew -Puniversal :argonlane-consumers:check`. The core JAR must contain all ten native libraries, matching digests and version metadata. Add `-PsignJce` when applicable.
3. Review the six library publications and BOM in `build/staging`. Java APIs have standard Javadoc and separate Dokka archives. Kotlin publishes Dokka under the Javadoc classifier. The GitHub Pages workflow publishes aggregate Dokka when a release is published.
4. For an authorized release, configure the Central Portal tokens and OpenPGP credentials in the environment using the names in `.env.example`. Keep `private-key.asc` out of version control. Use `./gradlew -Puniversal -PsignJce --no-configuration-cache publishAggregationToCentralPortal` for the verified signed provider. For a deliberately unsigned distribution, substitute `-PunsignedJce` consistently during staging and publication. The USER_MANAGED deployment requires final approval in Central Portal. Normal development builds use the configuration cache.
