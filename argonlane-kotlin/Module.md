# Module argonlane-kotlin

Import `com.smushytaco.argonlane.kotlin.*` for the engine and runtime DSLs, scoped resources, password verification, rehashing and migration. Spring extensions use the same package and require the Spring Security adapter.

Use `64.MiB` or `4096.bytes` for typed sizes and `engine.workspaceCharge` for the runtime allocation charge. Use `"1GiB / 4".toMemorySize()` for an immutable value or `"1GiB / 4".toMutableMemorySize()` for an independent accumulator. Both parsers require exact division, while `3.bytes / 2` rounds down to one byte.

An immutable size supports multiplication on either side of an `Int` or `Long` factor, as in `4 * 64.MiB`. Mutable accumulators support in-place arithmetic such as `total *= 4`. Parse editable settings with `toMutableMemoryBudget()`, `toMutableMemoryBudgetSetting()` or `toMutableMemoryLockAllowance()`. Use `toImmutable()` to snapshot a finite value or preserve its special token for a builder.
