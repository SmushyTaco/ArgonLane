# Page locking and process limits

[API guide](API.md) | [Runtime and resource management](runtime.md) | [Memory sizes](memory.md) | [Diagnostics and errors](diagnostics.md)

All four locking settings default to `OFF` on Windows, Linux, macOS and FreeBSD, on both x64 and ARM64. Set each independently. A builder copied with `toBuilder()` preserves each value. To disable one category, set just that category to `OFF`.

**Migrating from development builds.** Replace `sensitiveMemoryLock` with the three independent settings below. Set all three to the former value to retain the same behavior. Spring Boot rejects the removed `argonlane.runtime.sensitive-memory-lock` property. Replace it with `temporary-memory-lock`, `pepper-memory-lock` and `derived-key-memory-lock` under `argonlane.runtime`. The workspace setting remains `workspaceMemoryLock` (`workspace-memory-lock` in Boot).

| Setting | Scope | Budget |
| --- | --- | --- |
| `workspaceMemoryLock` | Argon2 working blocks, including cached workspaces | `workspaceMemoryBudget` |
| `temporaryMemoryLock` | Password encodings, private snapshots, native staging and temporary output | `temporaryMemoryBudget` and `sensitiveMemoryBudget` |
| `pepperMemoryLock` | `runtime.copySecret` and the acceptance of fixed and rotating peppers | `pepperMemoryBudget` and `sensitiveMemoryBudget` |
| `derivedKeyMemoryLock` | Native key storage returned by `engine.deriveSecret` | `derivedKeyMemoryBudget` and `sensitiveMemoryBudget` |

## Sensitive pages

```java
try (var runtime = Argon2Runtime.builder()
        .temporaryMemoryLock(MemoryLock.BEST_EFFORT)
        .pepperMemoryLock(MemoryLock.REQUIRED)
        .derivedKeyMemoryLock(MemoryLock.REQUIRED)
        .sensitiveMemoryBudget(MemorySize.ofMiB(1))
        .pepperMemoryBudget(MemorySize.ofKiB(64))
        .temporaryMemoryBudget(MemorySize.UNLIMITED)
        .derivedKeyMemoryBudget(MemorySize.ofKiB(512))
        .build();
     var pepper = runtime.copySecret(pepperBytes)) {
    var engine = Argon2.builder().runtime(runtime).secret(pepper).build();
    try (var key = engine.deriveSecret(password, salt, 32)) {
        // Use the key inside this scope. Copies have their own protection requirements.
        boolean locked = key.isLocked();
    }
}
```

Each category set to `OFF` skips locking, page accounting and lock statistics. With `BEST_EFFORT`, ArgonLane requests a lock before use and keeps the budget charge even if the OS refuses. With `REQUIRED`, a refusal raises `MemoryLockException` before writing into unlocked storage.

## Shared and individual budgets

Every enabled category draws from `sensitiveMemoryBudget` (1 MiB by default) and can also have its own ceiling. `temporaryMemoryBudget`, `pepperMemoryBudget` and `derivedKeyMemoryBudget` each default to `MemorySize.UNLIMITED`. The shared budget and category budgets accept a `MemoryBudget`. Supply a positive size to set a ceiling and `MemorySize.UNLIMITED` to remove it. The last value for each setting wins. `toBuilder()` preserves all four values, including for disabled categories.

| Configuration | Effect |
| --- | --- |
| Defaults | A single 1 MiB ceiling across enabled categories |
| Shared 1 MiB, pepper 64 KiB | Peppers cannot exceed 64 KiB and also consume shared capacity |
| Shared unlimited, pepper 64 KiB | Only peppers have a ceiling, assuming other categories retain their defaults |
| All four unlimited | Usage and OS outcomes are still tracked. ArgonLane applies no sensitive budget ceiling |

No bytes are set aside in advance. Each reservation checks the category ceiling first and the shared ceiling second, atomically. A request that exactly fits both limits succeeds. Exceeding either one immediately raises `ResourceLimitException` with `BUDGET_EXCEEDED`, including in best-effort mode. The charge is the page-rounded payload, excluding allocator bookkeeping and alignment overhead. Releasing a reservation restores both capacities. Disabling a budget has no effect on locking, wiping, or the separate workspace budget.

`MemoryBudget` permits `MemorySize` and `MemoryBudget.Unlimited`. Use `budget.isUnlimited()` or match `budget instanceof MemorySize size` before doing arithmetic. The sensitive ceilings do not accept `automatic`. See [automatic and unlimited settings](runtime.md#automatic-and-unlimited-settings) for all supported combinations.

For example, on a 4 KiB page system with all three categories enabled, a live 32-byte pepper and a 32-byte derived secret each hold 4 KiB. A character password can also require a page for its encoding and one for native staging during derivation. After the call, the temporary charge drops to zero and the two open secrets still account for 8 KiB.

With temporary locking off, a synchronous operation can borrow a confined native password buffer directly. The current implementation uses this path from 1 KiB through 4 KiB inclusive for mixed or non-ASCII UTF-8, built-in UTF-16 encodings and binary snapshots when the owning runtime pools workspaces. Text encoding works independently of workspace pooling. Large ASCII-only UTF-8 inputs keep the JDK array encoder. Without pooling, binary snapshots stay on the heap so verification can pack them into a fresh workspace allocation. The allocation can live while the request waits for admission. Each such buffer is bounded, erased and released after the operation, including on failure. These buffers are separate from pooled workspaces. Shorter inputs keep the packed heap path. Larger inputs and other charsets retain the ordinary Java staging path.

When temporary locking is enabled, each private staging area packs short inputs and output together. A text encoding, a pepper and a returned secret each have their own lifetime and may need additional pages. Text encodings and snapshots can occupy pages while waiting for admission. The charset encoder reserves its maximum bounded size for non-UTF-8 input. Temporary pages are erased, unlocked and released on scope exit. A returned secret stays charged until closed and can outlive the runtime. Prefer try-with-resources.

Use `runtime.copySecret(byte[])` or `runtime.copySecret(MemorySegment)` for managed peppers. A rotating keyring should return a fresh managed secret from each successful `open`. The standalone `Secret.copyOf(data, MemoryLock.REQUIRED)` overloads accept both source types and operate outside runtime budgets. The original overloads remain unlocked. Only `pepperMemoryLock(REQUIRED)` rejects unlocked fixed and rotating peppers. Selecting strict temporary or derived-key locking leaves pepper acceptance unchanged. Borrowed peppers keep their own allocation policy. Inspect `secret.memoryLockResult()` for the original outcome and `secret.isLocked()` for current state.

Inspect a single category with `runtime.temporaryMemoryStats()`, `runtime.pepperMemoryStats()` or `runtime.derivedKeyMemoryStats()`. Each returns a `SensitiveMemoryStats` snapshot with `reservedMemory()` for the current reservation, cumulative successful and failed lock attempts, budget rejections and the last OS refusal. `categoryBudgetRejections()` and `globalBudgetRejections()` distinguish the two ceilings. `budgetRejections()` adds the counts. If both would reject the same request, only the category counter increases. A shared rejection counts against the requesting category even if another category occupies the budget. Closing an owner refunds its own category. Standalone secrets and externally borrowed peppers do not add a second charge.

`runtime.sensitiveMemoryStats()` returns the combined totals and the most recent OS refusal across all three categories in one snapshot. Separate reads may see different instants under concurrency. Counts describe allocations. A single login can involve multiple requests. The existing JFR failure event records OS refusals with `ALLOCATE` and `MEMORY_LOCK`, including best-effort fallbacks. No password length, password bytes or key material is emitted.

The policy applies to private native storage. Caller inputs, direct buffers, heap arrays returned by `deriveKey`, JCA keys, the public `PasswordBuffers.withEncoded` byte-array callback and Java character snapshots remain outside it. During a same-encoding migration, one snapshot uses the stronger of the two temporary policies. Separate encodings use their respective runtimes. Avoid retaining Java strings and erase mutable inputs. Page locking cannot exclude all copies from the Java heap, OS crash dumps, hibernation, registers or thread stacks.

See the [memory locking benchmarks](benchmarks.md#memory-locking) to compare sensitive buffer costs, lock status checks and operating system probes.

## Workspace pages

`MemoryLock.OFF` is the default. `BEST_EFFORT` tries to lock each owned workspace and allows it to remain pageable if the OS refuses. `REQUIRED` rejects unlocked storage before use, including unlocked caller-supplied workspaces. A successful one-page diagnostic can coexist with a quota failure on a 64 MiB allocation.

```java
var parameters = Argon2Parameters.builder().memory(MemorySize.ofMiB(64)).build();
try (var runtime = Argon2Runtime.builder()
        .workspaceMemoryLock(MemoryLock.REQUIRED)
        .adjustMemoryLockLimits(true)
        .build()) {
    var diagnostics = runtime.memoryLockDiagnostics();
    var probe = runtime.probeMemoryLock(parameters);
    if (!probe.succeeded()) {
        throw new IllegalStateException("Workspace lock failed " + probe + ", diagnostics " + diagnostics);
    }
    try (var workspace = runtime.allocateWorkspace(parameters)) {
        // Use the workspace with an engine configured for this runtime and profile.
    }
}
```

Three calls answer different questions.

- `runtime.memoryLockAdjustment()` reports the initial request. Both `adjustMemoryLockLimits(true)` and an active page-lock policy are required. Otherwise the result is `NOT_REQUESTED`. A sufficient existing allowance counts as success. A failed or capped request still leaves the runtime free to try an actual lock.
- `runtime.memoryLockDiagnostics()` reads the current process limits without changing them. `requestedAllowance()` is this runtime's original budget before combining runtimes, or zero when skipped. `adjustment()` is the original result. `query()` describes the latest read. A failed read leaves `limits()` empty. You can query limits even with locking disabled or after closing the runtime.
- `runtime.probeMemoryLock(parameters)` tries one workspace after lane rounding. `probeMemoryLock(MemorySize.ofMiB(128))` tests an exact payload. Both allocate temporary page-isolated memory, lock it and immediately unlock it on success. They work with any policy and never adjust the limits themselves. Run these probes at startup. They consume the aligned reservation budget, can evict cached storage and throw `ResourceLimitException` if they would bypass queued work or exceed the available budget. Allocation errors propagate. A successful probe gives no guarantee about simultaneous or future locks.

## Understanding a diagnostic snapshot

The `MemoryLockLimits` type identifies the process policy in use. The limits describe the entire process, including other users of locked memory. They do not measure currently available RAM.

| Platform | Result from `diagnostics.limits()` | Meaning |
| --- | --- | --- |
| Linux, macOS, FreeBSD | `MemoryLockLimits.Unix` | `softLimit()` and `hardLimit()` each return a `MemoryBudget`. Use `isUnlimited()` to test for `MemorySize.UNLIMITED`. Both `MemorySize.ZERO` and `MemorySize.MAX` are finite. |
| Windows | `MemoryLockLimits.Windows` | `minimum()` and `maximum()` are working-set sizes. `hardMinimum()` and `hardMaximum()` indicate enforcement. The OS reserves part of the minimum for overhead. |

Inspect `MemoryLockResult.status()` and `osError()` for the portable category and numeric OS error. Zero means no native error code was reported. For example, Windows error 1453 means `QUOTA_EXCEEDED` and errors 5 and 1314 mean `PERMISSION_DENIED`. On Unix a failed `mlock` with `ENOMEM` or `EAGAIN` is reported as `QUOTA_EXCEEDED` when the request alone exceeds the observed finite soft limit. Other resource shortages stay `INSUFFICIENT_MEMORY`, including when the limit query fails. The original errno is preserved. Other locked pages and OS policies can affect the outcome.

For a real allocation, use `workspace.memoryLockResult()` or `blocks.memoryLockResult()` for the original attempt and `isLocked()` for current state. `MemoryLockException.result()` carries the same detail for strict failures. Unlock and restoration errors use the cleanup stage.

## Process-wide effects

`adjustMemoryLockLimits(true)` lets runtimes sharing a loaded copy of ArgonLane coordinate a process-wide request. Adjustment is off by default. Each runtime adds its workspace ceiling when workspace locking is enabled to the smaller of its shared sensitive ceiling and the sum of enabled category ceilings. Disabled categories contribute zero. Cached workspaces already count toward the workspace ceiling. The runtime applies `memoryLockAllowance` to the combined amount before coordination with other runtimes.

For example, a 256 MiB locked workspace budget plus 4 MiB of enabled sensitive budgets produces a 260 MiB request. A 128 MiB cap reduces that request to 128 MiB. A 512 MiB cap leaves it at 260 MiB. The allowance controls only the requested OS adjustment. It neither reserves RAM nor limits allocations or actual locks. No request is made if adjustment is off or all locks are off.

When the combined amount is unlimited or exceeds `MemorySize.MAX`, automatic adjustment requires an explicit positive cap. Otherwise `build()` rejects the configuration before making an OS request. Unlimited settings on disabled categories and a finite shared ceiling over unlimited sensitive categories are both valid.

```java
try (var runtime = Argon2Runtime.builder()
        .pepperMemoryLock(MemoryLock.BEST_EFFORT)
        .sensitiveMemoryBudget(MemorySize.UNLIMITED)
        .memoryLockAllowance(MemorySize.ofKiB(64))
        .adjustMemoryLockLimits(true)
        .build()) {
    var requested = runtime.memoryLockDiagnostics().requestedAllowance();
}
```

`runtime.memoryLockAllowance()` returns the configured cap or `MemorySize.AUTOMATIC`. Read `runtime.memoryLockDiagnostics().requestedAllowance()` for the actual contribution before coordination. Restore automatic sizing with `memoryLockAllowance(MemorySize.AUTOMATIC)` or Kotlin assignment. Spring Boot accepts `automatic` or a finite size under `argonlane.runtime.memory-lock-allowance`.

- **Linux, macOS and FreeBSD** use `getrlimit` and `setrlimit` for `RLIMIT_MEMLOCK`. ArgonLane raises only the soft limit, preserves any higher or unlimited allowance and caps the request at the existing hard limit. A capped request reports `QUOTA_EXCEEDED` even when a partial increase succeeds. For example, with a 64 KiB soft limit and 1 MiB hard limit, a 2 MiB budget can raise the allowance to 1 MiB. A single 1 MiB lock may still succeed. Configure a larger hard limit in the host or service manager if needed. Additional restrictions include macOS per-task and system limits and FreeBSD's unprivileged locking policy.
- **Windows** adds 4 MiB once for working-set overhead and rounds up to 64 KiB. This margin is a sizing heuristic. The policy preserves a larger minimum or maximum, raises the soft maximum only as needed, respects hard maximums and preserves enforcement flags.

Close runtimes and workspaces explicitly. Cached pages can stay locked until eviction. A caller-owned workspace or managed secret can outlive the runtime and delays its allowance release until the last reservation closes. ArgonLane recalculates the limits for remaining runtimes and attempts to restore the original values on final release. It skips a write if it observes a later external change. OS queries and updates are separate operations. Avoid concurrent limit management by other libraries or independent class loaders. Leave the option off when the host owns this policy.

See the [Linux resource limits](https://man7.org/linux/man-pages/man2/getrlimit.2.html), [macOS resource limits](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_resource.c), [FreeBSD locking policy](https://github.com/freebsd/freebsd-src/blob/main/sys/vm/vm_mmap.c) and [Windows working-set limits](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-setprocessworkingsetsizeex).

## Kotlin and Spring Boot

```kotlin
argon2Runtime {
    workspaceMemoryBudget = MemorySize.AUTOMATIC
    maxCachedMemory = MemorySize.UNLIMITED
    memoryLockAllowance = 128.MiB
    workspaceMemoryLock = MemoryLock.BEST_EFFORT
    temporaryMemoryLock = MemoryLock.BEST_EFFORT
    pepperMemoryLock = MemoryLock.REQUIRED
    derivedKeyMemoryLock = MemoryLock.REQUIRED
    sensitiveMemoryBudget = 2.MiB
    temporaryMemoryBudget = MemorySize.UNLIMITED
    pepperMemoryBudget = 64.KiB
    derivedKeyMemoryBudget = "1 MiB".toMemoryBudget()
    adjustMemoryLockLimits = true
}.use { pool ->
    val engine = argon2id { runtime = pool }
    val report = pool.memoryLockDiagnostics
    val limits = report.limitsOrNull
    if (limits is MemoryLockLimits.Unix) {
        val soft = limits.softLimit
        val hard = limits.hardLimit
    }
    val result = engine.probeMemoryLock()
    val code = result.osErrorOrNull
}
```

Kotlin exposes both Unix bounds and all four sensitive memory budgets as `MemoryBudget` properties. Use `pool.pepperMemoryBudget.finiteSizeOrNull` to read a finite ceiling or `null` for unlimited. The `toMemoryBudget()` string extension uses the Java grammar.

In Kotlin, `runtime.withSecret(bytes) { ... }`, `runtime.withSecret(segment) { ... }` and `engine.withPepper` use the pepper policy and close managed copies on exit. `engine.withDerivedSecret` uses the derived-key policy. Read `runtime.temporaryMemoryStats`, `runtime.pepperMemoryStats`, `runtime.derivedKeyMemoryStats` or `runtime.sensitiveMemoryStats` for snapshots. Inspect `secret.memoryLockResult` for the individual allocation.

For the equivalent Boot-managed runtime, use YAML.

```yaml
argonlane:
  enabled: true
  runtime:
    workspace-memory-budget: automatic
    max-cached-memory: unlimited
    memory-lock-allowance: 128 MiB
    workspace-memory-lock: best-effort
    temporary-memory-lock: best-effort
    pepper-memory-lock: required
    derived-key-memory-lock: required
    sensitive-memory-budget: 2 MiB
    temporary-memory-budget: unlimited
    pepper-memory-budget: 64 KiB
    derived-key-memory-budget: 1 MiB
    adjust-memory-lock-limits: true
```

Replace the earlier Windows-only builder and DSL option `adjustWindowsWorkingSet` with `adjustMemoryLockLimits`, the getter `windowsWorkingSetAdjustment()` with `memoryLockAdjustment()` and the Boot key `adjust-windows-working-set` with `adjust-memory-lock-limits`. Boot applies these options when it creates the runtime. For a custom runtime bean, set the options on its builder.
