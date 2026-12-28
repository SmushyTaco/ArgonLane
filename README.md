# ArgonLane

ArgonLane brings [RustCrypto Argon2](https://docs.rs/argon2/0.6.0/argon2/) to Java 25 and Kotlin through the Foreign Function & Memory API. Use it for salted password hashes, authenticated hash upgrades, or key derivation from passwords. The same engine powers the Spring Security encoder, Boot starter and Java cryptography provider.

[API guide](docs/API.md) · [API reference](https://smushytaco.github.io/ArgonLane/) · [Package guide](docs/API.md#package-guide) · [Examples](examples/README.md) · [Build and release](CONTRIBUTING.md) · [Security](SECURITY.md)

## Why ArgonLane?

- Store a salted PHC string, verify it and upgrade it during a successful login.
- Set per-runtime memory and concurrency limits. Choose automatic workspace reuse or manage the workspace yourself.
- Use the same engine from Java, Kotlin and Spring without installing a native toolchain.

## Performance

One local run on a Core i9-14900KF with Windows x64 and Temurin 25 measured the following raw Argon2id v1.3 throughput at 64 MiB, three passes and four lanes. Higher is faster. Results depend on the machine, available workers and workload.

| Configuration | One client, hashes/s | Four clients, hashes/s |
| --- | ---: | ---: |
| ArgonLane default | 42.05 | 48.41\* |
| ArgonLane with pooling | 50.23 | 55.80 |
| ArgonLane sustained load | 30.81 | 80.91 |
| argon2-jvm 2.12 | 31.23 | 55.27 |
| Bouncy Castle 1.87, initialized | 11.05 | 31.95 |
| Bouncy Castle LTS 2.73.14, initialized | 11.37 | 28.95 |

\* ArgonLane defaults to four shared workers and two active hashes at a time. With four clients and four lanes, argon2-jvm can use up to 16 workers. This explains much of the gap. In a separate four-client test, setting only `workerThreads(8)` raised ArgonLane throughput by 31%. For sustained traffic, `sustainedLoad()` outperformed argon2-jvm in the table above.

Run `./gradlew :benchmarks:compareLibraries` for four [comparison tables](docs/benchmarks.md#library-comparisons) with argon2-jvm and both Bouncy Castle editions. The suite measures raw Argon2id throughput and Java heap allocation.

## Feature comparison

| Integration | Choose it for |
| --- | --- |
| Core Java | Password storage, key derivation, migration and explicit runtime control |
| Kotlin | DSL configuration, extensions and scoped key use |
| Spring Security | A standalone password encoder and migration helpers |
| Spring Boot | Property-based configuration, conditional beans and metrics |
| JCA | KDF and SecretKeyFactory integration. Check [provider signing](CONTRIBUTING.md#provider-signing) first. |

## Installation

The project version is 1.0.0. Before publication, run `./gradlew prepareKotlinIdeaImport` and point your build at this checkout's `build/staging` Maven repository. Gradle Kotlin DSL dependencies look like this.

```kotlin
dependencies {
    implementation(platform("com.smushytaco:argonlane-bom:1.0.0"))
    implementation("com.smushytaco:argonlane")
    // Optional
    implementation("com.smushytaco:argonlane-kotlin")
}
```

Enable native access on the JVM that runs the application.

| Launch mode | JVM option |
| --- | --- |
| Class path or Spring Boot executable JAR | `--enable-native-access=ALL-UNNAMED` |
| Module path | `--enable-native-access=com.smushytaco.argonlane` |

## Java quick start

```java
import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.password.PasswordBuffers;

final class Accounts {
    private final Argon2 engine = Argon2.id();

    String register(char[] password) {
        try {
            return engine.hash(password);
        } finally {
            PasswordBuffers.wipe(password);
        }
    }

    boolean authenticate(char[] password, String stored) {
        try {
            return engine.verify(password, stored);
        } finally {
            PasswordBuffers.wipe(password);
        }
    }
}
```

Store the entire PHC string, including the version, costs, salt and tag. Default writes use Argon2id v1.3 with 64 MiB, three passes, four lanes, a random 16-byte salt and a 32-byte tag. `verifyAndRehash` can return a fresh replacement after successful authentication. Update the database only if the stored value still matches the one you checked.

## Kotlin quick start

```kotlin
import com.smushytaco.argonlane.kotlin.*

val engine = argon2id { memory = 64.MiB }
val salt = engine.generateSalt()
engine.withDerivedKey(password, salt, 32) { bytes ->
    // Initialize the cipher here. The temporary byte array is cleared on exit.
}
```

Keep the salt and derivation parameters with the ciphertext. See [Kotlin examples](docs/kotlin.md) for scoped operations.

## Spring Boot quick start

Add `implementation("com.smushytaco:argonlane-spring-boot-starter")` alongside the BOM and enable the starter.

```yaml
argonlane:
  enabled: true
```

Existing encoder beans take precedence. See [Spring Boot configuration](docs/spring-boot.md) for encoder selection and [migration examples](docs/applications.md#spring-security) for legacy hashes.

## Platform compatibility

The universal core JAR bundles x64 and ARM64 binaries for Windows, macOS, FreeBSD and Linux with either glibc or musl. On Alpine, use a musl JDK and install `libgcc`. A local source build targets its host by default. Use [cross-compilation](docs/cross-compilation.md) to build all ten.

## Documentation

- [API and package guide](docs/API.md) · [Application guide](docs/applications.md) · [Examples](examples/README.md)
- [Password handling](docs/passwords.md) · [Migration](docs/migration.md) · [Memory](docs/memory.md)
- [Runtime](docs/runtime.md) · [Diagnostics and JFR](docs/diagnostics.md) · [Benchmarks](docs/benchmarks.md)
- [Build and release](CONTRIBUTING.md) · [Security](SECURITY.md)

Licensed under [Apache 2.0](LICENSE). See [native dependencies](THIRD-PARTY.md).
