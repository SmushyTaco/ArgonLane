# Module argonlane

Start with `Argon2` in `com.smushytaco.argonlane` for password hashing and key derivation.
Use `config` for parameters and limits, `memory` for sizes, budgets and locking, `password` for credentials, writes and verification,
and `migration` for migration routes, rehash plans and decisions. The `lowlevel` package
provides explicit workspace and block access. The `listener` and `report`
packages support monitoring. See `platform` for diagnostics and `exception` for typed failures.

Use an immutable `MemorySize` for builder settings. Construct it with a unit factory such as `MemorySize.ofMiB(64)` or pass a `MemoryUnit` to `MemorySize.of(amount, unit)`. For repeated calculations, take a `toImmutable()` snapshot of a `MutableMemorySize` before configuration. `MemorySize.parse("(64MiB + 63B) * 4")` includes alignment for four workspaces with locking off.

Parse editable settings with `MutableMemoryBudget.parse`, `MutableMemoryLockAllowance.parse` or `MutableMemoryBudgetSetting.parse`. Finite results are independent accumulators. The `UNLIMITED` and `AUTOMATIC` aliases on `MutableMemorySize` share the immutable tokens on `MemorySize`. Call `toImmutable()` before supplying a setting to a builder.
