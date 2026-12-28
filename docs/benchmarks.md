# Benchmarks

[Contributing](../CONTRIBUTING.md#building-from-source) | [API guide](API.md)

Run commands from the repository root. To list every registered JMH method, run `./gradlew :benchmarks:run --args="-l"`. Short class filters work across the adapter, comparison, engine, memory, password and runtime packages. If a saved filter uses a fully qualified name, update its package before comparing runs.

- [Library comparisons](#library-comparisons)
- [Engine and cryptographic operations](#engine-and-cryptographic-operations)
- [Password hashing and verification](#password-hashing-and-verification)
- [Memory management and locking](#memory-management-and-locking)
- [Runtime scheduling and admission](#runtime-scheduling-and-admission)
- [Workspace caching and eviction](#workspace-caching-and-eviction)
- [Spring integration and observability](#spring-integration-and-observability)
- [Comparative benchmarks](#comparative-benchmarks)
- [Allocation profiling](#allocation-profiling)

### Comparing JMH forks

The Gradle runner and installed benchmark launcher check the primary score of each measured JVM after timing ends. They group results by JMH trial, including parameters, mode and thread count. Warmup forks, individual iterations and secondary metrics such as GC allocations do not count as extra JVMs. The original JMH scores and result file are unchanged.

With an explicit `-rff results.json`, the runner also writes `results.json.forks.csv` alongside the result. Each row includes the requested fork count, measured result count, units, individual scores and a status. The spread is `100 × (largest / smallest − 1)` for positive, finite primary scores.

| Status | Meaning |
| --- | --- |
| `ok` | Two or more measured forks agree within 15%, inclusive. |
| `drift` | Spread exceeds 15%. Check the individual scores and repeat before drawing conclusions. |
| `insufficient` | A single process (`-f 0` or `-f 1`) cannot establish between-fork agreement. |
| `incomplete` | The number of observed results differs from the expected count. |
| `invalid` | A primary score is nonpositive or nonfinite, or the ratio is nonfinite. |

Drift, incomplete results and invalid scores trigger warnings without discarding samples or failing the build. A trial that produces no JMH result has no row. Check JMH failures separately. The 15% threshold is a diagnostic shared with the scheduling controls. It does not establish statistical significance.

### Comparing separate runs

For a baseline, run `./gradlew :benchmarks:run --args="WorkflowBenchmark[.]verify$ -p pooling=true -p scheduling=SHARED -p active=2 -p workers=4 -bm avgt -t 1 -prof gc -rf json -rff baseline.json"`. Repeat with `"-PjmhBaseline=benchmarks/baseline.json"` and a different output such as `-rff current.json`. Keep the property quoted in PowerShell. The Gradle property resolves from the project root. The JMH output resolves from the benchmark module. The installed launcher also accepts the `ARGONLANE_JMH_BASELINE` environment variable.

To compare saved JSON without measuring again, run `./gradlew :benchmarks:run --args="--compare baseline.json current.json"` with both paths relative to the benchmark module. Keep each report's `.environment.properties` alongside it. The metadata binds the JSON digest, native digest, launcher JVM, OS, CPU, available topology and affinity, and requested profilers. CPU eligibility cannot establish worker placement or machine load.

Reusing an explicit result path retires its previous generated comparison before JMH starts, even for non-JSON output or a run without a baseline. A failed comparison also clears the old scores before parsing. Use distinct filenames to keep earlier comparisons. If a symbolic link, an input report or an unrecognized file occupies the comparison path, choose a different destination.

Read `current.json.comparison.csv` together with both fork reports. Matching uses the benchmark, mode, threads and complete parameter map. Units and execution settings including warmup, measurement, batch sizes, forks, JDK and JVM arguments must agree. Missing, new, ambiguous, invalid, incomplete or incompatible data receives no percentage. Legacy files without fingerprints yield exploratory changes marked `unverified`. Stale fingerprints or different hosts or native digests prevent comparison. A positive change means a higher score, which is slower for elapsed time and faster for throughput. The same largest-to-smallest 15% spread check applies across sessions independently of within-session drift.

### Allocation estimates and lifecycle

With `-prof gc -rff results.json -rf json`, `results.json.allocations.csv` preserves JMH's overall normalized score and gives each measured JVM's median before the last iteration, final value and signed difference in bytes per operation. Use at least four measured iterations. An increase greater than both 16 B/op and 15% of the median triggers `final-spike` when the earlier range stays within that margin. A wider earlier range produces `noisy`. Invalid, incomplete and insufficient samples are marked explicitly. No samples are removed from JMH. A spike may include teardown or other JVM activity and does not establish its cause. Heap metrics exclude native storage.

Run `./gradlew :benchmarks:run --args="RuntimeLifecycleBenchmark -t 1 -prof gc -rf json -rff lifecycle.json"` to measure an unused runtime lifetime, first use plus shutdown, and closing a warmed runtime separately with and without workspace pooling. Each warmed runtime performs one synthetic 64 KiB operation. For `closeWarmed`, invocation setup is outside the timed close but contributes to profiler totals. Use the timing to assess shutdown latency and the complete lifetimes for allocation comparisons.

### Prepared segments and temporary protection

Run `./gradlew :benchmarks:run --args="SegmentBenchmark -t 1 -p memoryKiB=65536 -p pooled=false -prof gc"` for the default cost. Repeat with `-t 4` for contention or `-p memoryKiB=64` to emphasize staging overhead. Each trial shares one runtime and uses independent output buffers per caller. Compare `wrapped` with `heap` to isolate wrapper creation. The `direct` and `mixed` cases use prepared native memory. The `arrays` and `peppered` cases reuse their output arrays too. Set `-p policy=OFF` to measure unlocked calls only. The `REQUIRED` trials fail if the host refuses page locking.

Use `freshViews`, `preparedInputs` and `copiedOutput` to measure three different ways of returning a new 32-byte array. The first creates three heap views, the second retains the two input views, and the third clones a thread-exclusive destination and clears it after each call. The original `wrapped` and `heap` methods retain their destination arrays.

Run `./gradlew :benchmarks:run --args="SegmentBenchmark.raw -p memoryKiB=64 -p policy=OFF -p passwordBytes=20,47,48,257 -prof gc"` to compare matches, mismatches and peppered verification. With a 16-byte salt and two 32-byte tags, 47 password bytes fill the 128-byte block. An unlocked 48-byte input uses 129 bytes. Peppered verification exercises the general native comparison. Repeat with `policy=REQUIRED` on a host with sufficient page-lock limits, or with `memoryKiB=65536` for default costs. Measure process memory separately because the GC profiler excludes native scratch and worker threads.

### Workspace expiration under load

`WorkspaceExpiryBenchmark.checkout` shares one pooled runtime across callers. One admission slot repeatedly drains the last cache entry. Two slots allow concurrent work. Each call returns a fresh 32-byte result. Run both thread counts in separate forks and compare the same workspace size, slot count and timeout.

```sh
./gradlew :benchmarks:run --args="WorkspaceExpiryBenchmark.checkout -t 1 -prof gc"
./gradlew :benchmarks:run --args="WorkspaceExpiryBenchmark.checkout -t 4 -prof gc"
```

Each trial uses a single lane and pass. `memoryKiB=64` emphasizes scheduling overhead and `65536` exercises longer checkouts. The `idleMillis` values are zero for the untimed control, one for frequent expiry checks and 60000 for the normal timeout. A short timeout can cause real evictions. Compare the distribution across forks because scheduling and JVM optimizations can change heap allocation. Use the [runtime guide](runtime.md) for timer behavior and the [buffer guide](low-level.md) for input lifetimes.

### Returns during long admissions

Run `./gradlew :benchmarks:run --args="WorkspaceReturnBenchmark.returns -t 1 -prof gc"` to count the timer threads that dispose four successive workspaces. A synthetic admission holds one slot while the second slot repeatedly derives and returns storage. Each return expires after one millisecond. `gapMillis=4` adds a pause after disposal, long enough to span multiple idle intervals. `gapMillis=0` tests immediate reuse of the slot.

With `cacheable=true` the outstanding admission can return a workspace. The same timer should handle all four expirations, even with long gaps. The `false` control holds a slot that cannot populate the cache. The timer can retire between returns. Divide `expirations` by `timers` for disposals per observed timer. Counting restarts at the beginning of each four-return sample keeps observations independent across invocations. Elapsed time includes intentional waits and should only be compared at the same gap.

### Caller and JVM-wide allocation by phase

Run these tasks separately so each mode starts in a fresh JVM. Each task writes `benchmarks/build/reports/allocations-<mode>-64.csv`.

```sh
./gradlew :benchmarks:derivationAllocations -PallocationMode=fresh
./gradlew :benchmarks:derivationAllocations -PallocationMode=pooled
./gradlew :benchmarks:derivationAllocations -PallocationMode=pooled_untimed
./gradlew :benchmarks:derivationAllocations -PallocationMode=workspace
./gradlew :benchmarks:derivationAllocations -PallocationMode=peppered
./gradlew :benchmarks:derivationAllocations -PallocationMode=segments
./gradlew :benchmarks:derivationAllocations -PallocationMode=protected
./gradlew :benchmarks:derivationAllocations -PallocationMode=protected_segments
./gradlew :benchmarks:derivationAllocations -PallocationMode=protected_peppered
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent_segments
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent_protected
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent_protected_segments
./gradlew :benchmarks:derivationAllocations -PallocationMode=sustained
./gradlew :benchmarks:derivationAllocations -PallocationMode=boundary
./gradlew :benchmarks:derivationAllocations -PallocationMode=overflow
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent_pooled
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent_pooled_untimed
./gradlew :benchmarks:derivationAllocations -PallocationMode=concurrent_sustained
```

The default profile uses Argon2id with 64 MiB, three passes, four lanes and four shared workers. Each call returns a new 32-byte array. The standard synthetic input is 20 bytes and the salt is 16 bytes. Compare `fresh` with `pooled` for automatic reuse, `workspace` for caller-owned scratch and `peppered` for a borrowed secret with fresh scratch.

Compare `pooled` with `pooled_untimed` and `concurrent_pooled` with `concurrent_pooled_untimed` to isolate the effect of timed expiry. Both controls keep pooling enabled with the same worker and admission limits. The untimed controls disable idle eviction for measurement only.

Use `segments` to recreate the three heap views on every call, and `sustained` for the sustained-load preset. The `boundary` and `overflow` cases use 79 and 80 password bytes. With the salt, output and sentinel these require 128 and 129 bytes respectively, covering both staging paths. Compare each run with its own previous results because different inputs yield different keys.

Protected modes require a successful lock of the temporary staging pages for each call. They check the number of lock operations and outstanding reservations after measurement. Use a host that permits page locking. The peppered variants borrow an existing secret.

The concurrent modes run four platform threads against a shared runtime. They use two admission slots by default. The `concurrent_pooled` case enables reuse and `concurrent_sustained` selects the sustained-load preset. Setup, the first call and teardown are measured on the coordinator. Each worker starts its counter after the barrier, checks every result against the first call and stops counting before handing back its totals. Warmup and block sizes are per caller. Each CSV block reports the combined bytes and operation count for all callers.

The CSV separates setup, the first derivation, 180 additional warmup calls, four measured blocks of 25 calls and teardown. In single-caller runs with at least 127 warmup calls, the `call-128` row isolates a method handle specialization observed on Temurin 25. This call counts toward warmup. The JVM may specialize at a different time or skip specialization. Remaining warmup calls appear as `warmup-rest`. Compare the four `steady-*` rows in bytes per operation. Check their spread before drawing conclusions. Setup and teardown each count as one lifecycle operation. One-time JVM method-handle specialization can occur well after the first call. Increase `-PallocationWarmup` if measurements still drift. Use `-PallocationCalls` for the block size and `-PallocationMiB` for the memory cost.

This diagnostic requires a JVM with enabled `com.sun.management.ThreadMXBean` allocation counters. The original `bytes` and `bytesPerOp` columns count caller allocations. The additional `jvmBytes` and `jvmBytesPerOp` columns use the JVM-wide counter once per interval, including background activity. Concurrent workers start together and wait for the last caller to finish before returning results. Synchronization can add some JVM-wide overhead. CSV formatting happens after all measurements. Neither counter includes native workspace bytes.

For comparisons, hold the input, output and memory settings constant. Confirm that later blocks have settled and compare the same windows across builds. Try `-PallocationMiB=1 -PallocationWarmup=20000` for a longer diagnostic warmup, then check the actual deployment profile. A short run can miss later JIT changes. Keep the original JMH GC estimate alongside these counters. Its last iteration can include printing or runtime shutdown costs that are paid once per trial.

## Library comparisons

Run `./gradlew :benchmarks:compareLibraries` on a host supported by all three libraries. Read `benchmarks/build/reports/comparison/comparison.md` and `samples.csv`. The benchmark module alone depends on argon2-jvm and Bouncy Castle. Each edition of Bouncy Castle runs on its own classpath. A missing native dependency or mismatched result fails the comparison.

Each row measures raw Argon2id v1.3 with a deterministic 20-byte input, 16-byte salt and fresh 32-byte output. Profiles are 64 MiB with three passes and four lanes (one and four clients), 64 MiB with three passes and one lane, and 19 MiB with two passes and one lane. The caller workspace and initialized BC modes exclude initial allocation. The copied-output mode clones a reusable result and clears scratch. The prepared-input mode wraps only the new output on each call.

The runner reverses mode and profile order between two rounds. Each mode starts in a separate JVM per round with 20,000 small warmup calls. Each profile has two 250 ms warmups and four 600 ms measurement blocks. Throughput averages the two round rates and includes completion of operations in flight. Single-client ms/hash is its reciprocal. Heap columns are median caller and JVM-wide allocated bytes per operation over eight blocks. They exclude native storage and do not measure peak resident memory. Keep the machine idle and compare results on the same hardware and JVM.

For isolated JMH trials run `./gradlew :benchmarks:run --args="LibraryBenchmark.derive -p route=DEFAULT,SUSTAINED -p profile=64-3-4 -t 4 -prof gc"`. Both routes leave worker count, scheduling, admission, pooling and memory budgets automatic. `HashBenchmark` remains a controlled experiment with explicit worker and pooling overrides. Its `sustained=true` parameter alone does not measure the untouched preset.

## Engine and cryptographic operations

Run `./gradlew :benchmarks:run --args="EngineConstructionBenchmark -t 1 -prof gc"` to compare direct configuration, imported parameters, copying an engine, and changing a single imported cost. The fixture reuses the random source, policy and runtime. The `between` and `betweenCharsets` cases build migrations between existing engines with default and explicit encodings. The `budgets` case exercises all seven memory settings without starting workers. Use `KeyInputBenchmark` alongside it to measure the effect on JCA construction.

Run `./gradlew :benchmarks:run --args="HashBenchmark -bm avgt -p memory=64 -p lanes=1,4 -p workers=4"`. Use `-bm sample` for percentiles, `-bm thrpt -t 4` for concurrent throughput, `-prof gc` for Java allocations and `-bm ss -wi 0 -i 1 -f 10` for first calls in fresh forks. Setup initializes worker pools before timing. Measure startup separately. Use an OS profiler for RSS and CPU utilization. JMH compares raw derivation into the same-size destination with a fresh workspace, a reusable workspace, and a pre-initialized Bouncy Castle generator. Each client owns its mutable buffers. Compare `fresh` with `wrappedViews` to measure whole-array dispatch against constructing three segment views per request. Compare `reuse` with `preparedViews` to evaluate array staging against existing views. Both use a caller-owned workspace and a preallocated output array. Bouncy Castle and JMH are development dependencies.

Use `./gradlew :benchmarks:run --args="AssociatedDataBenchmark -t 1 -prof gc"` to compare 0 and 32 bytes of associated data with and without a fixed key. Each thread owns a 64 KiB, one-pass runtime fixture, input buffers and reusable blocks. The three measurements cover derivation into an existing output, encoded verification and explicit memory fill. Compare `gc.alloc.rate.norm` within each case. The empty input shares the operation's zero-length native storage. A nonempty input copies its defensive snapshot directly into native storage without an intermediate heap segment. The fixed key excludes keyring lookup and creation from the measurements. Use the normal production profile for deployment timing.

Run `./gradlew :benchmarks:run --args="KeyInputBenchmark -t 1 -prof gc"` to compare plain and peppered JCA key spec construction and cleanup. Both reuse a configured builder. The encoding, raw verification and raw derivation cases use ISO-8859-1. The raw operations use a synthetic 8 KiB, one-pass, single-lane profile to expose overhead. Use production settings for capacity planning.

### Workflows and primitive operations

Use `./gradlew :benchmarks:installDist` to install the JMH launcher. On Windows use the corresponding `.bat` file. Compare sample times with `-bm thrpt -tu s` for throughput and `-t 1` for light traffic.

```sh
benchmarks/build/install/benchmarks/bin/benchmarks 'WorkflowBenchmark.verify$' -bm sample -t 4 -p workers=4,8 -p active=2,4 -p scheduling=SHARED,ISOLATED -p pooling=false,true
benchmarks/build/install/benchmarks/bin/benchmarks BlockXorBenchmark LibraryDigestBenchmark PasswordLimitBenchmark -prof gc
```

`WorkflowBenchmark.mixed` includes a delayed key provider. Its budget of 256 MiB plus 252 bytes fits four aligned 64 MiB workspaces. `missingKey` measures an unavailable key and `rejectAndRecover` measures a full budget followed by a retry. `BlockXorBenchmark` compares whole-block XOR with public word accessors. `LibraryDigestBenchmark` compares full-array and streaming SHA-256 over synthetic files, excluding library loading. `PasswordLimitBenchmark` covers UTF-8 input over the default PHC byte limit.

## Password hashing and verification

### PHC parsing

Run `./gradlew :benchmarks:run --args="PhcParsingBenchmark -prof gc"` to compare the time and heap allocations of parsing and encoding synthetic records. The fifteen cases combine `revision=omitted,16,19` with `metadata=none,keyid,data,both,maximum`. Setup checks the exact canonical text, encoded length, 16-byte salt and 32-byte tag. The `parse` method reads a fresh record, `encode` formats an already parsed record, and `roundTrip` parses and formats in one operation. All three run without the native bridge. Compare `gc.alloc.rate.norm` across builds for each revision and metadata combination. Versionless records serve as a control because they omit the version field entirely. The maximum case uses an 8-byte key ID and 32 bytes of associated data.

Run `./gradlew :benchmarks:run --args="PasswordWriteBenchmark -t 1 -prof gc"` for fresh binary hashes, authenticated text writes, caller-supplied salts, peppered writes, larger records, early length refusals and strict encoding failures. Derivations use a synthetic one-pass, single-lane, 8 KiB profile to expose write overhead. The fresh and authenticated cases include salt generation. Compare `explicitSalt` (16-byte salt, 32-byte tag) with `wideRecord` (32-byte salt, 64-byte tag) to measure the effect of record size. `keyedWrite` includes key lookup and closure. `publicFactory` isolates the defensive copies made by `PasswordHash.of` without deriving a tag. Compare like cases across builds. The GC profiler measures JVM heap allocations only.

Use `./gradlew :benchmarks:run --args="ParsedVerificationBenchmark -p memoryKiB=64 -p cacheSize=auto -p keyed=false -t 1 -prof gc"` for the corresponding parsing and verification paths. Compare `gc.alloc.rate.norm` in bytes per operation separately from elapsed time. These small fixtures isolate Java overhead and are unsuitable as deployment settings.

The benchmark methods `parse`, `verify`, `verifyEncoded` and `verifySpring` measure PHC parsing alone, parsed binary verification, encoded binary verification and Spring character verification respectively. Each trial checks the same record on all three verification paths.

Run `./gradlew :benchmarks:run --args="ParsedVerificationBenchmark[.](verify|verifyMismatch)$ -p memoryKiB=8 -p cacheSize=auto -p workers=1 -p keyed=false -p tagBytes=16,32,64 -t 1 -f 3 -prof gc -rf json -rff tags.json"` for the verification allocation sweep. The fixture checks the stored tag and salt lengths before timing. Use `-p saltBytes=16,32 -p tagBytes=32 -p keyed=false,true` for a separate salt staging sweep. A length other than 32 bytes pins the output size automatically. At 32 bytes, `fixed=true` explicitly pins the usual variable-length default. Compare each length and outcome with the same case on the previous build. Use `-p memoryKiB=65536 -p lanes=4 -p passes=3 -p workers=4` instead of the small profile for deployment-scale latency.

Timed verification methods check each result. An unexpected mismatch or rejection fails the trial. `verifyMismatch` requires a completed comparison with the `MISMATCH` status. Missing-key and input-limit trials require their specific rejection statuses. Use `-foe true` to stop JMH at the first failure.

### Rehashing and migration

Run `./gradlew :benchmarks:run --args="RehashAssessmentBenchmark -t 1 -prof gc"` for metadata-only policy checks. Compare `explicit` and `inferred` on the same parsed record, `needsExplicit` for the boolean answer, `encodedExplicit` for the cost including PHC parsing, and `plan` for a same-engine migration decision with the default PHC output length. The synthetic profiles cover matching settings, historical iterations, a missing revision and rotations that retain higher costs. Use `-p profile=mixedRotation` to exercise a target with more memory and a longer tag but fewer iterations and a shorter salt. Compare `-p profile=rotation,rotationVeto,current` with `RehashAssessmentBenchmark.plan` to measure default rotation, a rotation with a custom policy veto, and an unchanged record. Setup checks the decisions before timing. Compare both `ns/op` and `gc.alloc.rate.norm` (bytes per operation). These measurements exclude password verification and replacement writes.

Run `./gradlew :benchmarks:run --args="ProfileReuseBenchmark -t 1 -prof gc"` to compare successful and mismatched plain verification, assessment, upgrade, migration, and Spring routing. The synthetic 8 KiB fixtures use current and historical profiles. Compare `assess` with `assessBytes` for matching UTF-8 and binary inputs. The `assessMismatch` case checks an incorrect password with an explicit legacy charset. Historical upgrades and migrations include writing a replacement. The malformed Spring input is rejected before hashing. Compare normalized heap allocation and average time for each profile separately.

Run `./gradlew :benchmarks:run --args="VerificationInputBenchmark -t 1 -prof gc"` to compare parsed verification (`verifyText`) and conditional upgrades (`upgradeText` and `upgradeBytes`). All three use the same bytes for each fixture and check a current record. Neither upgrade generates a replacement. The one-pass 8 KiB profile makes staging costs visible. Use the comparison benchmarks for production-sized hashing costs.

- `-p input=SHORT,ASCII_4K,UTF8_4K` covers short UTF-8 and two 4 KiB encodings with different character counts.
- `-p input=UTF16,UTF16_LONG,LATIN1` covers UTF-16 with a byte order mark and a single-byte charset.
- `-p pooled=true,false` varies workspace reuse independently of the password staging strategy.
- `-p lock=OFF,BEST_EFFORT` compares ordinary storage with page-accounted native storage. The latter still uses native staging if the OS declines to lock pages.

Compare the same input, pooling and locking settings across builds. The GC profiler measures JVM heap allocations only. Moving bytes into a native arena can lower that number while still consuming native memory.

### Shared validation and encoding

Run `./gradlew :benchmarks:run --args="SharedRulesBenchmark -t 1 -prof gc"` to measure the shared checks used by verification, migration and key derivation. Compare `verifyBytes` with `verifyText` on the same encoded record. The `invalid` and `oversized` cases stop before derivation. The `arithmetic` and `report` cases isolate memory accounting and report construction. The single-lane, one-pass 8 KiB profile keeps native work short.

## Memory management and locking

Run `./gradlew :benchmarks:run --args="BufferErasureBenchmark -t 1 -prof gc"` and repeat with `-t 4`. Each thread wipes its own 32-byte ranges. Compare confined and shared arenas with ordinary direct byte buffers, changing offsets, a direct character view and a mix of buffer origins. Compare `wipe` with `reusableSegment` for each kind. The latter prepares an exact view for fixed ranges and slices a full view for changing byte offsets. Both methods include cursor changes in the timed work. `MIXED` cycles through two arena-backed views, a direct byte buffer and its slice at one call site. `MIXED_MOVING` advances the offset after each pass through all four views. Each worker has exclusive access to the range it wipes. See [reusing a segment](passwords.md#reusing-a-segment-for-repeated-wipes) for Java and Kotlin examples.

Check individual `gc.alloc.rate.norm` iterations after warmup. HotSpot can eliminate the temporary segment view when it inlines the stable native wipe handle. A mix of buffer origins can still allocate JDK lifetime bookkeeping. Larger buffers may need more warmup time to reach the same compilation tier. Small fractional values can include profiler overhead. These results depend on the JVM and the workload.

Run `./gradlew :benchmarks:run --args="WipeBenchmark -t 1 -prof gc"` and repeat with `-t 4` for concurrent erasure. Each worker owns its native segment and direct view. Compare `nativeWipe` with `nativeFill` and `heapWipe` with `heapFill` at the same byte count. The direct buffer result includes converting the view to a segment. The benchmark measures repeated writes to warm storage and excludes initial allocation, native loading and page locking. It cannot prove secure erasure.

For heap measurements, each worker allocates eight arrays of the selected size, interleaved with small padding arrays to vary placement. JMH selects one array before each iteration and reuses it for all timed invocations in that iteration. Both `heapWipe` and the `Arrays.fill` control use the same rotation. This reduces sensitivity to the placement of a single allocation without adding array selection to the measured work. The JVM determines actual placement.

The default eight measurement iterations cover one complete rotation. When overriding the count, use multiples of eight and compare several forks. For two rotations of the 4 KiB case, run `./gradlew :benchmarks:run --args="WipeBenchmark.heap -p size=4096 -i 16 -f 2 -prof gc"`.

Run `./gradlew :benchmarks:run --args="MemorySizeBenchmark -t 1 -prof gc"` to measure literal and compound parsing, named and explicit unit construction, and in-place reassignment. Compare `mutableExpression` with `copiedExpression` to see whether the JVM eliminates the intermediate immutable value. Check `gc.alloc.rate.norm` alongside latency.

Run `./gradlew :benchmarks:run --args="MemoryAmountBenchmark -prof gc"` to compare checked primitive sums, repeated immutable addition and a reusable thread-confined accumulator. Each sum processes 256 precomputed charges and returns one immutable result. The report accessor benchmark measures one read.

### Memory locking

Use the same [process limits and locking policy](memory-locking.md) when comparing builds.

To compare all three sensitive categories set to `OFF` against all three set to `REQUIRED`, run the JMH benchmark with a working lock allowance. Strict mode aborts on a refused lock so a fallback cannot distort the comparison.

```sh
./gradlew :benchmarks:run --args="SensitiveMemoryBenchmark -f 2 -wi 3 -i 5"
```

The benchmark isolates one 32-byte secret copy and close, a full byte-array derivation, and a character password derived into a closeable key. It uses the same default Argon2 profile and leaves workspace locking off in both cases.

To measure lock checks and JVM heap allocation, run the following benchmark. It times `Argon2Blocks.isLocked()` before and after close separately from the single-page diagnostic and the 64 KiB runtime probe. Both probes include OS calls and can report a refusal. Compare runs under the same process limits.

```sh
./gradlew :benchmarks:run --args="MemoryLockBenchmark -f 3 -wi 3 -i 5 -w 500ms -r 500ms -prof gc"
```

## Runtime scheduling and admission

To isolate the effect of worker count and scheduling, run `./gradlew :benchmarks:run --args="HashBenchmark.(fresh|reuse) -bm thrpt -tu s -t 4 -p memory=64 -p lanes=4 -p workers=4,8 -p sustained=false,true -prof gc"`. Repeat with `-t 1` to measure the single-client tradeoff. The shared configuration allows four admissions by default. Set `-p slots=2` with four callers to exercise admission queue reuse. The isolated preset selects two slots at four workers and four at eight. By default, `fresh` measures fresh scratch and `reuse` measures a caller-managed workspace. Add `-p pooled=false,true` to compare runtime-managed workspace reuse on `fresh` and `wrappedViews`. Set `-p passes=2 -p memory=19 -p lanes=1` for the smaller profile. The sustained setting uses automatic admission slots and ignores `slots`. The Java heap profiler includes JVM overhead and excludes native scratch memory.

For repeated measurements with single-client controls, use the [scheduling comparison](#scheduling-comparison).

Run `./gradlew :benchmarks:run --args="AdmissionBenchmark -t 1 -prof gc"` to measure Kotlin queue and overhead accessors, construction of retained upgrade and migration results, and rejection of bare and prefixed payloads one character over the limit. The fixture prepares its inputs before measurement. Compare `gc.alloc.rate.norm` in bytes per operation alongside the average time. These cases exclude native hashing.

Run `./gradlew :benchmarks:run --args="FailureBenchmark -t 1 -prof gc"` to compare secret initialization and cleanup, immediate budget rejection, and failed workspace eviction. The admission cases run with and without a listener. The eviction cases include allocating, clearing and releasing an 8 KiB workspace. They inject a failure after release and exclude password hashing. Compare average time and JVM heap bytes per operation across identical JVM and host settings.

## Workspace caching and eviction

Run `./gradlew :benchmarks:run --args="WorkspaceBenchmark -t 1 -prof gc"` to compare a 64 KiB derivation using a warmed runtime cache (`pooled`), caller-owned storage (`exact`), a workspace already charged to the runtime (`reserved`), a retained view into 64 MiB or a fresh view per call. Each thread has independent storage. Owner creation and disposal are outside the timed methods. `scoped` includes the additional prefix wipe on closing each view. This small diagnostic profile is for measuring scratch handling only.

Run `./gradlew :benchmarks:run --args="WorkspaceLookupBenchmark -t 1 -prof gc"` to isolate exact-size cache hits and misses at 2, 4, 16, 64 and 256 entries. A hit includes returning the workspace. `hit` targets the most recently returned of distinct sizes. `mixed` cycles through a repeatable mix of sizes. Add `-p uniform=true` to exercise the oldest matching entry when every workspace has the same size. These measurements exclude hashing, initial allocation and index construction.

Run `./gradlew :benchmarks:run --args="WorkspaceEvictionBenchmark -t 1 -prof gc"` to measure one eviction at the cache entry limit and two evictions under memory pressure. The fixture fills each cache before measurement, then uses a callback to return the same synthetic storage. The measured cycle includes detachment, accounting, the callback and reinsertion. It excludes native allocation and disposal. Compare `gc.alloc.rate.norm` across cache sizes. A JVM may eliminate a batch object in this fixture even when it escapes in the real runtime.

### Disposal and failure handling

To measure disposal latency and JVM heap allocation, run the following JMH cases. The eviction benchmarks recycle storage to isolate cache bookkeeping. The failure benchmarks release real workspaces and simulate disposal errors during admission and return.

```sh
./gradlew :benchmarks:run --args="WorkspaceEvictionBenchmark FailureBenchmark.evictionQuiet FailureBenchmark.returnFailures -p entries=4 -f 3 -wi 3 -i 5 -w 500ms -r 500ms -prof gc"
```

For concurrent requests with different workspace sizes, see [mixed workspace latency](#mixed-workspace-latency).

## Spring integration and observability

### Routing and verification

Measure Spring routing, normalized profile access and parsed verification with the GC profiler. Use identical options on both builds. Compare the writer, alias and bare PHC cases separately because only the prefixed cases parse a route ID. `routerMatch` includes authentication. The tiny workspace here isolates adapter costs and is unsuitable for real passwords.

```shell
./gradlew :benchmarks:run --args="AdapterBenchmark.(routerUpgrade|bareUpgrade|aliasUpgrade|routerMatch|profileTagLength)$ -f 3 -tu ns -prof gc"
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark.verify$ -p memoryKiB=8 -p cacheSize=auto -p workers=1 -p keyed=false,true -f 3 -tu ns -prof gc"
```

Use `RoutedTextBenchmark` to compare Spring snapshot validation and encoding costs. Both routes authenticate the current prefixed record with the same small workspace. Each group contains four characters and encodes to five bytes in UTF-8 or four in Latin-1. The 819-group UTF-8 input occupies 4095 bytes. Setup checks that each case authenticates without generating a replacement. Alternate the builds on the same processors and inspect allocation by fork as well as the average.

```shell
./gradlew :benchmarks:run --args="RoutedTextBenchmark.verify$ -f 4 -wi 5 -w 300ms -i 6 -r 350ms -tu ns -prof gc"
```

### Policy and encoder construction

Compare matching and mixed-cost metadata under the default and custom policies with the same JMH options on both builds. The custom policy reads the reasons and, for a mixed profile, both the reductions and downgrade flag. The other cases measure migration builder copies and Spring encoder construction. These benchmarks use synthetic metadata without deriving a password.

```shell
./gradlew :benchmarks:run --args="ObservationBenchmark -f 3 -wi 5 -w 300ms -i 6 -r 350ms -tu ns -prof gc"
```

### Spring Boot metrics

Run `./gradlew :benchmarks:run --args="ObserverBenchmark -t 1 -prof gc"` to measure steady-state Micrometer recording for completed, queued, rejected and failed admissions. The reports are prebuilt and the registry is warm. Results exclude report creation and the cost of first registration.

Run `./gradlew :benchmarks:run --args="BootMetricsBenchmark -t 1 -prof gc"` to compare parsed verification with metrics disabled and enabled. The benchmark uses a real Spring context, one pooled slot and a simple registry in both modes. It checks the timer before timing starts. The 64 KiB single-pass fixture isolates wrapper allocations. The 64 MiB fixture uses three passes and four lanes. Compare like profiles and report allocation separately from elapsed time.

For end-to-end overhead, run `./gradlew :benchmarks:run --args="BootMetricsBenchmark.verify -p memoryKiB=64 -prof gc"` with metrics both enabled and disabled. This small workload isolates wrapper costs.

## Comparative benchmarks

Both comparison harnesses report the percentage spread relative to the fastest control in `controlSpreadPct`. The `aboveP99` column counts sorted positions above the nearest-rank p99, including ties. With fewer than 100 observations, `p99IsMaximumRank` is true. These short windows are useful for smoke tests. Use longer measurements and independent repetitions to assess tail latency.

### Scheduling comparison

Run `./gradlew :benchmarks:schedulingComparison` for a paired comparison. It writes one row per window to `benchmarks/build/reports/scheduling-4.csv`. The task uses 64 MiB, three passes, four lanes, two slots and pooled storage. Each round measures both scheduling modes with one client before and after the four-client pair. The mode order reverses each round. The default is two rounds of five-second windows, each after 1.5 seconds of warmup. For longer eight-worker runs use the following command.

```sh
./gradlew :benchmarks:schedulingComparison -PschedulingWorkers=8 -PschedulingRounds=4 -PschedulingSeconds=8
```

The CSV includes counts, throughput, median and p99 wall time, mean queue, execution and release times, and mean service times for each half of a window. The companion `.csv.properties` file records the workload, JDK, OS, processor count, CPU topology, available affinity information and native digest. Windows uses the process mask and OS-reported processor classes. Linux records the allowed CPU list and sibling groups. Other hosts record best-effort topology and mark unavailable data as unknown. The benchmark never sets affinity. A mask describes eligibility, not worker placement.

To compare two runs on the same machine, preserve the first report under a separate name. Report paths below are relative to the benchmark build directory. The baseline path is relative to the repository root.

```shell
./gradlew :benchmarks:schedulingComparison -PschedulingReport=reports/reference.csv
./gradlew :benchmarks:schedulingComparison -PschedulingBaseline=benchmarks/build/reports/reference.csv.properties
```

Use `within-run` rows for internal comparisons and `comparable` rows for matching historical comparisons. Each mode compares both current controls with both controls from the first round or the corresponding saved round. The slowest of those four times must be at most 1.15 times the fastest. The same rule applies separately to the two half-window mean service times. Missing, nonpositive or nonfinite measurements count as drift. A mismatched environment or an unstable reference yields `environment-mismatch`. Only a complete stable run should serve as a reference. Regenerate older references after changing report formats. These flags do not fail CI.

### Mixed workspace latency

`MixedWorkspaceBenchmark` and `mixedWorkspaceComparison` alternate 32 and 64 MiB parsed records with three passes and four lanes. Both default to a shared four-worker runtime, two admission slots, and an idle-cache ceiling of 192 MiB plus 252 bytes within the total memory budget. This fits two workspaces of each size, including alignment.

| Profile | Total budget | Maximum idle entries |
|---|---:|---:|
| `admission` | 80 MiB | 4 |
| `return` | 256 MiB | 1 |
| `two` | 256 MiB | 2 |
| `retain` | 256 MiB | 4 |

For short JMH sampling runs, compare each profile separately.

```shell
./gradlew :benchmarks:run --args="MixedWorkspaceBenchmark -t 4 -bm sample"
```

For sustained comparisons, the defaults are `-PmixedProfiles=admission`, `-PmixedStarts=grouped,staggered,free`, `-PmixedObserved=false`, two rounds and ten seconds per measurement. The order reverses on alternate rounds. Use a unique report name for each run. Report paths are relative to `benchmarks/build`. Input paths are relative to the repository root.

```shell
./gradlew :benchmarks:mixedWorkspaceComparison "-PmixedReport=reports/reference-mixed.csv"
./gradlew :benchmarks:mixedWorkspaceComparison "-PmixedBaseline=benchmarks/build/reports/reference-mixed.csv.properties"
./gradlew :benchmarks:mixedWorkspaceComparison "-PmixedProfiles=admission,return,two,retain" "-PmixedStarts=free" "-PmixedObserved=both" "-PmixedReport=reports/cache.csv"
```

Four clients queue behind a temporary reservation that leaves less than 16 MiB free. The harness verifies that no client starts work before the gate opens. `GROUPED` starts four small requests, `STAGGERED` alternates sizes and `FREE` lets the scheduler order two small and two large requests. Three seconds of warmup precede each measurement. The clients then continue without barriers. Each window is bracketed by single-client controls on independent runtimes using a 64 MiB record, 500 ms warmup and a one-second measurement.

The CSV includes per-window count, throughput, percentiles, hits, misses, evictions and controls. Client timestamps and cache counters are sampled independently. Calls can straddle a boundary. With `-PmixedObserved=true` the CSV also includes mean admission, queue, execution and release times and release p99. These fields stay empty when disabled. Queue time is included in admission. Use `both` to measure each mode separately.

Use `-PmixedScheduling=isolated` to give each active operation a dedicated two-worker group in the sustained comparison. The default is `shared`. This changes scheduling alone. Both modes keep the same single-client control. Scheduling is recorded in the workload identity. Comparing different scheduling modes requires separate reports.

With the `admission` profile, the [80 MiB workspace budget](runtime.md#choosing-a-worker-scheduling-mode) allows two small requests to overlap, while a large request runs alone. Use `-PmixedObserved=true` to see how much time requests spend waiting for admission and how much they spend executing.

Each report also writes `<report>.tails.csv`. Each window has an aggregate row and one row per observed size. Within each row the benchmark uses nearest-rank p50, p95 and p99. `aboveP99` counts positions beyond the cutoff. `tailCount` includes all requests at or above the cutoff, including ties. A size represented by fewer than 100 completions has its maximum as p99. Read the count before drawing conclusions from a tail.

`tailMeanMs` and the four tail phase means describe the **same requests**. Queue is a subset of admission. The measured end-to-end duration includes client work outside the runtime phases. `tailLargeFraction` gives the share of 64 MiB requests in the selected tail. Phase columns stay blank when observation is off.

To opt into individual timings, run the following command. It adds `<report>.samples.csv` with synthetic workspace sizes, completion offsets relative to the start of the window, elapsed nanoseconds and optional phase durations. Data is written after each window and its final control. Warmup and drain completions are excluded. The default leaves sample export off. Use fresh report names to avoid confusing files from different runs.

```shell
./gradlew :benchmarks:mixedWorkspaceComparison "-PmixedProfiles=two,retain" "-PmixedStarts=free" "-PmixedObserved=true" "-PmixedRaw=true" "-PmixedReport=reports/timing.csv"
```

The properties file tracks completion independently of comparison quality. The same four-control rule applies in either comparison order. A spread above 15% flags `control-drift`. A difference over ten percentage points in large-request share, frequency of size changes between consecutive completions or hit rate flags `mix-mismatch`. The file preserves individual decisions and marks the entire run inconclusive if any comparison fails. Only complete, stable reports with matching metadata are eligible saved baselines. Regenerate references from earlier report formats.

#### Paired builds

Each paired row includes both sample counts, the positions above p99 in each window and the control spread. When either window contains fewer than 100 calls, `insufficient-tail` excludes its p99 from the summary. Mean, p50 and p95 remain eligible when the other checks pass. The sidecar records per-metric exclusion counts and decisions. A pair with any exclusion counts once toward `excludedPairs` and makes the overall comparison inconclusive.

A paired run writes the tail and optional raw files alongside each child CSV in `<report>.runs`. The parent sidecar uses `status=comparable` for matched conditions. This alone says nothing about latency changes. For mean, p50, p95 and p99, read `meanDeltaMs` (current minus reference), `ci95LowerMs`, `ci95UpperMs` and `effect`. The interval uses Student’s t distribution over paired window differences with one fewer degree of freedom than eligible pairs. Fewer than two eligible pairs yield no interval. A wholly positive interval indicates higher latency, a wholly negative interval lower latency. An interval including zero is uncertain. Incomplete sets and zero variance receive separate flags. These are exploratory per-metric intervals without a multiple-comparisons correction. Choose a primary metric before testing.

Use a trusted, compatible core JAR as the reference. Before launching either timed child, the harness checks the current platform's actual library bytes against each JAR's manifest and requires equal SHA-256 digests. Other platforms may differ. A mismatch fails the command and leaves a header-only CSV with an inconclusive sidecar and zero samples. Use independent reports when comparing native implementations. This mode runs each build in its own fresh JVM per round. It cannot be combined with `mixedBaseline`.

```shell
./gradlew :benchmarks:mixedWorkspaceComparison "-PmixedReferenceJar=reference/argonlane.jar" "-PmixedProfiles=return" "-PmixedStarts=free" "-PmixedObserved=both" "-PmixedRounds=4" "-PmixedSeconds=10" "-PmixedReport=reports/paired.csv"
```

Use an even number of pairs, preferably a multiple of four to balance build and observation order independently. Build order follows reference-first, current-first, current-first, reference-first. Raw per-window reports are in the adjacent `.runs` directory. The paired CSV preserves mismatches. The properties file records eligible pair counts and the mean of current minus reference for each scenario and metric. The standard error is the sample standard deviation of paired differences divided by the square root of the eligible pair count. It is omitted with fewer than two valid pairs. Check individual observations and excluded pairs before interpreting changes. Small samples give uncertain tail estimates.

## Allocation profiling

Use `-prof gc` and compare `gc.alloc.rate.norm` in bytes per operation. Record latency separately. Native workspaces and locked pages require OS-level measurements.

Use multiple fresh JVM forks for allocation comparisons. For a separate diagnostic run, append `-jvmArgsAppend -XX:-DoEscapeAnalysis` to the JMH arguments to expose allocations that HotSpot may normally eliminate. Report this control separately from normal JVM measurements.

### Parsed verification and cache boundaries

`ParsedVerificationBenchmark` uses synthetic, low-cost records to measure Java allocation and cache-boundary behavior. Use the 64 KiB fixture with one thread for allocation comparisons. The `cacheSize` parameter accepts a size expression or `auto` for two aligned workspaces. It replaces the old `cacheMiB` parameter. With two slots and four clients, compare `1MiB` and `auto` for a 1,024 KiB workspace. The first limit misses by 63 bytes. The second fits two workspaces at exactly 2 MiB plus 126 bytes. The total runtime budget always covers two aligned workspaces for the selected cost. These fixtures are only for measuring overhead.

```shell
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark -p memoryKiB=64 -p cacheSize=auto -t 1 -prof gc"
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark -p memoryKiB=1024 -p cacheSize=1MiB,auto -t 4 -bm sample"
```

### Historical profiles and versions

Compare the default variable-length engine with an explicit 32-byte output using `fixed=false,true`. For the historical control, the verifier uses a different pass count and a 48-byte output while the stored record remains at 32 bytes. For example, run the following allocation comparison.

```shell
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark.verify -p memoryKiB=64 -p cacheSize=1MiB -p keyed=false -p fixed=false,true -p historical=false,true -t 1 -prof gc -foe true"
```

The `revision` parameter selects the stored record's Argon2 version. The active write profile stays on v1.3. Set `revision=V10` and `historical=false` to isolate a revision change. With `versionless=true`, setup omits the version field and supplies the known source version through the verification policy. Each invocation checks the expected verification outcome.

```shell
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark.(verify|verifyMismatch)$ -p memoryKiB=64 -p cacheSize=1MiB -p keyed=false -p revision=V13,V10 -p versionless=false,true -p historical=false,true -t 1 -prof gc -foe true"
```

### Listener and keyring overhead

For listener overhead, compare `observed=false,true` with otherwise identical inputs. The listener stores each report in a volatile field. Set `historical=true` to verify an older record with different passes and tag length from the current write profile. Set `context=true` to supply nonempty associated data. The setup checks verification, observer dispatch and cache use before timing. Use multiple forks and compare allocation per operation separately from latency. The GC profiler measures Java heap allocation and excludes native workspace storage.

```shell
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark -p memoryKiB=64 -p cacheSize=auto -p keyed=false -p observed=false,true -t 1 -prof gc"
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark -p memoryKiB=64 -p cacheSize=auto -p keyed=true -p historical=true -p context=true -t 1 -prof gc"
./gradlew :benchmarks:run --args="ParsedVerificationBenchmark -p memoryKiB=65536 -p cacheSize=auto -p passes=3 -p lanes=4 -p workers=4 -p keyed=false -t 1 -prof gc"
```
