# Spring Boot starter

[API guide](API.md)

[Configuration](#configuration) | [Memory](#memory) | [Scheduling](#scheduling) | [Verification](#verification) | [Metrics](#metrics) | [Deployment](#deployment)

## Configuration

The starter targets Java 25, Spring Security 7 and Spring Boot 4. Enable the engine explicitly. A user-supplied encoder takes precedence and Boot reuses an application-provided runtime.

To register a Spring Security `PasswordEncoder` for new Argon2id hashes, add the following to `application.yaml`.

```yaml
argonlane:
  enabled: true
  password-encoder:
    mode: direct
```

Choose `argonlane.password-encoder.mode` for the integration you need.

| Mode | What Boot registers |
| --- | --- |
| `none` (default) | The core engine without a Spring password adapter |
| `direct` | An `ArgonLanePasswordEncoder` for Argon2 records |
| `delegating` | An encoder that routes by ID and can read legacy records |
| `verifier-only` | An `ArgonLanePasswordVerifier` without a Spring encoder or write-profile validation |

In verifier-only mode, register the authentication provider explicitly for Spring login. The injectable `Argon2` engine retains its normal hashing and upgrade APIs. Boot accepts `verifier-only`, `VERIFIER_ONLY` and `verifierOnly`.

### Example configuration

This example sets explicit write costs, runtime limits and verification ceilings. Check the ceilings against existing database records before deploying.

```yaml
argonlane:
  enabled: true
  charset: UTF-8
  password-encoder:
    mode: direct
    algorithm: argon2id
    version: V13
    memory: 64MiB
    iterations: 3
    parallelism: 4
    salt-length: 16
    output-length: 32
  runtime:
    sustained-load: false
    worker-threads: automatic
    worker-scheduling: automatic
    max-concurrent-operations: automatic
    workspace-memory-budget: automatic
    memory-lock-allowance: automatic
    max-queued-operations: 8
    workspace-pooling: automatic
    max-cached-workspaces: automatic
    max-cached-memory: automatic
    workspace-idle-timeout: 60s
    admission-timeout: 250ms
    workspace-memory-lock: "off"
    temporary-memory-lock: "off"
    pepper-memory-lock: "off"
    derived-key-memory-lock: "off"
    sensitive-memory-budget: 1 MiB
    temporary-memory-budget: unlimited
    pepper-memory-budget: unlimited
    derived-key-memory-budget: unlimited
    adjust-memory-lock-limits: false
  verification:
    allowed-algorithms: [argon2id]
    allowed-versions: [V13]
    max-memory: 128MiB
    max-iterations: 6
    max-parallelism: 8
    max-encoded-length: 512
    max-salt-length: 48
    max-tag-length: 64
    max-password-size: 4096B  # Count bytes in the selected charset, UTF-8 by default.
    accept-unpeppered: false
    # versionless-as: V13  # Only for verified legacy data with a known revision.
  metrics:
    enabled: false
```

Use enum names in both YAML and properties files. Numeric ordinals are rejected for encoder mode, algorithm, allowed algorithms, worker scheduling and all four memory-lock settings. Conventional Spring spellings such as `verifier-only`, `argon2id` and `best-effort` work alongside `VERIFIER_ONLY`, `ARGON2ID` and `BEST_EFFORT`. Use `automatic` to select the scheduling default.

### Application beans

Boot validates writable profiles at startup. Supplying your own engine prevents creation of an extra runtime. Boot closes its own runtime on shutdown. Your application remains responsible for closing a runtime it supplies.

Use beans for `PepperKeyring` and a custom `SecureRandom`. Keep secret material out of configuration metadata. See the [runnable Boot example](../examples/src/main/java/example/BootExample.java) for a password round trip.

## Memory

All size properties accept [memory literals and arithmetic expressions](memory.md#memory-sizes). Boot evaluates expressions during binding and rejects invalid values at startup. The table lists the effective defaults when no override is supplied. Use `automatic` or `unlimited` only where listed, as a standalone value.

| Property | Java type | Default | Accepted values |
| --- | --- | --- | --- |
| `argonlane.password-encoder.memory` | `MemorySize` | 64 MiB | Write cost in whole KiB |
| `argonlane.verification.max-memory` | `MemorySize` | 128 MiB | Verification ceiling in whole KiB |
| `argonlane.verification.max-password-size` | `MemorySize` | 4 KiB | Password byte limit after encoding |
| `argonlane.runtime.workspace-memory-budget` | `MemoryBudgetSetting` | `automatic` | Positive size, `automatic` or `unlimited` |
| `argonlane.runtime.max-cached-memory` | `MemoryBudgetSetting` | `automatic` | Positive size, `automatic` or `unlimited` |
| `argonlane.runtime.sensitive-memory-budget` | `MemoryBudget` | 1 MiB | Positive size or `unlimited` |
| `argonlane.runtime.temporary-memory-budget` | `MemoryBudget` | `unlimited` | Positive size or `unlimited` |
| `argonlane.runtime.pepper-memory-budget` | `MemoryBudget` | `unlimited` | Positive size or `unlimited` |
| `argonlane.runtime.derived-key-memory-budget` | `MemoryBudget` | `unlimited` | Positive size or `unlimited` |
| `argonlane.runtime.memory-lock-allowance` | `MemoryLockAllowance` | `automatic` | Positive size or `automatic` |

The shared sensitive budget and each category budget apply together when locking is enabled for that category. Setting a budget or allowance alone leaves locking off. The allowance caps the combined request for [process lock limit adjustment](memory-locking.md#process-wide-effects).

### Exact sizes and compound expressions

The requested cost survives lane rounding in the stored PHC record. For example, this configuration specifies the cost in KiB.

```yaml
argonlane:
  enabled: true
  password-encoder:
    memory: 65537KiB
  verification:
    max-memory: 131072KiB
```

For four private 64 MiB workspaces with locking off, allow 63 extra bytes per allocation. These equivalent configurations set the exact runtime budget and allow the cache to retain two workspaces. Quote expressions in YAML. In a properties file, omit the quotes.

```yaml
argonlane:
  enabled: true
  password-encoder:
    memory: "63MiB + 1024KiB"
  runtime:
    sustained-load: true
    workspace-memory-budget: "(64MiB + 63B) * 4"
    max-cached-memory: "2 * (64MiB + 63B)"
    sensitive-memory-budget: "1MiB + 512KiB"
    temporary-memory-budget: "2 * 128KiB"
    pepper-memory-budget: "1MiB / 16"
    derived-key-memory-budget: "512KiB - 128KiB"
    memory-lock-allowance: "2MiB + 4KiB"
  verification:
    max-memory: "1GiB / 8"
    max-password-size: "5KB - 904B"
```

```properties
argonlane.enabled=true
argonlane.password-encoder.memory=63MiB + 1024KiB
argonlane.runtime.sustained-load=true
argonlane.runtime.workspace-memory-budget=(64MiB + 63B) * 4
argonlane.runtime.max-cached-memory=2 * (64MiB + 63B)
argonlane.runtime.sensitive-memory-budget=1MiB + 512KiB
argonlane.runtime.temporary-memory-budget=2 * 128KiB
argonlane.runtime.pepper-memory-budget=1MiB / 16
argonlane.runtime.derived-key-memory-budget=512KiB - 128KiB
argonlane.runtime.memory-lock-allowance=2MiB + 4KiB
argonlane.verification.max-memory=1GiB / 8
argonlane.verification.max-password-size=5KB - 904B
```

The memory cost and verification ceiling still require a whole number of KiB after evaluation. The example budget assumes locking is off. For a different locking policy, use `runtime.workspaceCharge(parameters)` to include any page rounding. Omit `workspace-memory-budget` to let Boot follow the locking policy and preset automatically. With locking off, the ordinary budget equals `(128MiB + 63B) * 2` and the sustained budget equals `(64MiB + 63B) * 4`. With sustained load enabled, an automatic `max-cached-memory` follows the full workspace budget.

### Migrating older property names

When migrating an existing Boot configuration, replace each old key with its new name and include the original unit in the value. Boot rejects unknown settings under `argonlane` when it binds the enabled configuration.

| Previous key under `argonlane` | Replacement with an example value |
| --- | --- |
| `password-encoder.memory-mib` or `password-encoder.memory-kib` | `password-encoder.memory=64MiB` |
| `verification.max-memory-mib` or `verification.max-memory-kib` | `verification.max-memory=128MiB` |
| `verification.max-password-bytes` | `verification.max-password-size=4096B` |
| `runtime.memory-budget-mib` | `runtime.workspace-memory-budget=256MiB` |
| `runtime.max-cached-memory-mib` | `runtime.max-cached-memory=128MiB + 126B` |

## Scheduling

Set `argonlane.runtime.sustained-load=true` to use the [sustained-load preset](runtime.md#resetting-individual-runtime-settings). Explicit settings take precedence over preset values. The [workspace cache](runtime.md#admission-and-private-workspace-reuse) retains idle workspaces only when pooling is enabled.

With `argonlane.runtime.worker-scheduling=isolated`, `worker-threads` must divide evenly among `max-concurrent-operations` slots. All slots share `workspace-memory-budget`. If memory allows just one operation, it still uses only its assigned group. See the [four-worker sizing example](runtime.md#choosing-a-worker-scheduling-mode).

Spring Boot accepts `automatic` for the [eight runtime settings](runtime.md#resetting-individual-runtime-settings) in the [example configuration](#example-configuration). The token is case-insensitive and ignores surrounding whitespace. Use it in a higher-priority configuration source to reset an inherited value. For example, `argonlane.runtime.max-cached-workspaces=automatic` restores the preset entry count while keeping a configured byte limit. Invalid values and unsupported uses such as `max-queued-operations: automatic` fail at startup.

Omitting a preset setting and explicitly selecting `automatic` give the same bound value in `ArgonLaneProperties.runtime()`.

| Runtime settings | Spring Boot value before runtime resolution |
| --- | --- |
| `workerThreads`, `workerScheduling`, `maxConcurrentOperations`, `workspacePooling`, `maxCachedWorkspaces` | `null` |
| `workspaceMemoryBudget`, `maxCachedMemory`, `memoryLockAllowance` | `Automatic.AUTOMATIC` |

Read `Argon2Runtime` for the resolved worker, scheduling, concurrency, pooling and cache settings. The runtime's `memoryLockAllowance()` retains the configured setting. Use `memoryLockDiagnostics().requestedAllowance()` for the actual request.

## Verification

### Revisions and limits

The revision settings `password-encoder.version`, `verification.allowed-versions` and `verification.versionless-as` accept only the case-sensitive enum names `V10` (Argon2 1.0) and `V13` (Argon2 1.3). Use `V13` for the default writer. To read both revisions, set `argonlane.verification.allowed-versions=V10,V13`. Numeric values and enum ordinals fail at startup. The PHC format still uses `v=16` for `V10` and `v=19` for `V13`. Existing hashes need no conversion.

When omitted, the algorithm and version allowlists follow the engine's configured variant and revision. Explicit lists constrain the writable profile even with an application-supplied encoder. Leave `versionless-as` unset to reject versionless records. Use `accept-unpeppered` only to migrate records without a key ID.

### Character encodings and legacy records

`argonlane.charset` defaults to UTF-8 for Boot-created direct, delegating and verifier-only Spring adapters. `argonlane.password-encoder.spring-argon2-charset` independently defaults to UTF-8 for both historical aliases when `spring-argon2-aliases` is enabled. The injected core engine keeps its UTF-8 overload defaults. Register a separate legacy route before changing encodings on an existing database. Changing the property alone does not migrate stored hashes.

For the [migration helper](spring-security.md#credential-aware-migration), select `delegating` and add these properties under `argonlane.password-encoder`.

```yaml
mode: delegating
write-id: argonlane
spring-argon2-aliases: true
spring-argon2-charset: UTF-8
accept-bare-argon2: true
upgrade-legacy-ids: true
```

Use `ArgonLaneEncoderCustomizer` to register legacy encoders in delegating mode. Use a `MigrationPolicy` bean for the default route permissions and a `RehashPolicy` bean for upgrade rules.

## Metrics

Set `argonlane.metrics.enabled=true` to enable Micrometer. Boot looks for a registry after singleton initialization so later auto-configuration can supply it. With no registry, the application runs without metrics.

The managed runtime combines ordered listener beans. Micrometer observes the engine's actual runtime, including operations from other engines sharing it. Closing the context detaches the metrics listener and removes its gauges. Application-owned gauges and cumulative counters and timers remain available.

Metrics include [request duration, queue time, active operations and rejections](runtime.md#runtime-settings-and-listeners). Tags use finite categories and exclude identifiers and password-derived values.

| Metric | Meaning |
| --- | --- |
| `argonlane.memory.bytes` | Logical workspace bytes |
| `argonlane.memory.charged.bytes` | Workspace bytes including runtime-owned padding |
| `argonlane.cache.*` | Cache gauges for `idle`, `charged.bytes`, `hits`, `misses`, `unused` and `evictions` |

## Deployment

### Hybrid jlink runtime

A modular Spring Boot application can ship its own Java runtime. Link ArgonLane core into the image and keep the application and Spring dependencies in a sibling `lib/` directory. Several Spring JARs are automatic modules, which work on the runtime module path but cannot be linked directly with `jlink`.

The following example runs the repository's non-web [Spring consumer](../verification/consumers/spring-module-client/src/main/java/consumer/spring/Main.java). Run the [build and consumer checks](applications.md#build) first. They assemble the staged JARs in `verification/consumers/build/graalvm-consumers/spring/`.

1. In a fresh directory, copy `argonlane-1.0.0.jar` from that set next to a new `lib/` directory. Copy **every other JAR** from the set into `lib/`. Keep core out of `lib/` so the application uses the copy in the image.
2. Run the following commands from that directory with JDK 25 on your path. On Windows, use `.\runtime\bin\java.exe` for the second command.

```sh
jlink --module-path argonlane-1.0.0.jar --add-modules com.smushytaco.argonlane,java.desktop,java.management,java.naming,java.sql,java.instrument,jdk.unsupported --output runtime
./runtime/bin/java --enable-native-access=com.smushytaco.argonlane --module-path lib -m consumer.spring/consumer.spring.Main --hybrid
```

The consumer's `--hybrid` flag checks the module locations before Boot starts. A successful run exits with code zero after authentication and credential migration. For your own application, replace the consumer JAR and its module/main class, omit `--hybrid`, and include your application's runtime dependencies as separate JARs. Use a regular modular application JAR here. A Boot executable JAR with nested dependencies uses a different launch mode.

Ship `runtime/` and `lib/` together. Build the image for each target OS and architecture with a matching JDK and a core JAR containing the target's native library. The module list above covers the non-web sample. Include additional JDK modules your application needs, such as `jdk.jfr` for Flight Recorder. Rebuild the image when updating core or the JDK.
