# Running the ArgonLane examples

Follow the [build prerequisites](../CONTRIBUTING.md#building-from-source), then run the commands from the repository root. On Windows, replace `./gradlew` with `.\gradlew.bat`. The tasks build the local native library and enable native access for each example JVM.

| Example | Command | What it checks |
| --- | --- | --- |
| [Java](src/main/java/example/HashExample.java) | `./gradlew :examples:javaHashExample` | Password verification and migration decisions |
| [Kotlin](src/main/kotlin/example/HashExample.kt) | `./gradlew :examples:kotlinHashExample` | Verification and key derivation with a scoped workspace |
| [JCA](src/main/java/example/JcaExample.java) | `./gradlew :examples:jcaExample` | AES-256 key derivation with an explicit provider |
| [Spring Security](src/main/java/example/SpringSecurityExample.java) | `./gradlew :examples:springSecurityExample` | Prefixed and bare Argon2 hashes and rejection of a wrong password |
| [Spring Boot](src/main/java/example/BootExample.java) | `./gradlew :examples:bootExample` | Starter configuration and password verification from a packaged Boot JAR |

Run `./gradlew :examples:check` to execute all five examples and check Java documentation. Each example fails the build if a check fails. The examples do not print passwords, hashes or derived keys. Spring Boot also writes startup logs.

The examples use demonstration passwords. The Java and Kotlin examples use small memory settings to keep the checks fast. Choose your application's [cost parameters](../docs/configuration.md) and [runtime limits](../docs/runtime.md) for your deployment. See the [JCA guide](../docs/jca.md) for provider signing requirements.
