# Memory sizes and budgets

[API guide](API.md) | [Memory locking](memory-locking.md)

## Memory sizes

`MemoryAmount`, `MemorySize`, `MutableMemorySize` and `MemoryUnit` live in `com.smushytaco.argonlane.memory`. A size stores a nonnegative number of bytes up to `Long.MAX_VALUE`. Immutable sizes with equal byte counts have the same value, regardless of the original unit.

```java
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.memory.MemoryUnit;

var cost = MemorySize.ofMiB(64);
var limit = MemorySize.of(128, MemoryUnit.MEBIBYTES);
var budget = MemorySize.parse("(64 MiB + 63 B) * 4");
var overhead = budget.minus(cost.multipliedBy(4)); // 252 B
```

| Unit system | Accepted symbols | Example |
| --- | --- | --- |
| Bytes | `B` | `4096B` |
| Binary, powers of 1024 | `KiB`, `MiB`, `GiB`, `TiB`, `PiB`, `EiB` | `1 MiB` equals 1,048,576 bytes |
| Decimal, powers of 1000 | `KB`, `MB`, `GB`, `TB`, `PB`, `EB` | `1 MB` equals 1,000,000 bytes |

`MemorySize.parse` and `MutableMemorySize.parse` accept the same literals and expressions. Both use a single parser that computes the byte count before creating the result. Write each size as an unsigned decimal integer followed by a case-sensitive unit symbol. Whitespace is optional between tokens. Use parentheses to group terms. Multiplication and division take precedence over addition and subtraction. Operators at the same precedence evaluate from left to right.

| Expression | Result |
| --- | --- |
| `256MiB + 252B` | 268,435,708 bytes |
| `4 * (64MiB + 63B)` | 268,435,708 bytes |
| `1GiB - 128MiB` | 896 MiB |
| `1GiB / 4` | 256 MiB |
| `1GB + 64MiB` | 1,067,108,864 bytes |

Add or subtract like quantities. Use unitless integers to scale a size, such as `64MiB * (2 + 2)`. Only a unitless integer may be a divisor. The final result must have a unit. Mixing sizes with bare numbers in addition, multiplying two sizes and dividing by a size are invalid.

All intermediate results must be exact nonnegative integers through `Long.MAX_VALUE`. For example, `3B / 2` fails even if a later multiplication would restore a whole byte count. Write `1536MiB` for one and a half GiB. Decimal fractions, signs, percentages, powers and implicit multiplication are unsupported.

The parser accepts up to 1,024 UTF-16 code units including whitespace and 16 levels of parentheses. Invalid syntax, overflow, negative results, division by zero and inexact division throw `IllegalArgumentException` with the zero-based position of the offending token or the end of input. `toString()` formats the evaluated byte count in the largest exact unit. Zero prints as `0 B`. Parsing that output always recovers the same size.

Use `toBytes()` for the exact count. `toKiB()` and `to(unit)` discard the remainder. `toKiBExact()` and `toExact(unit)` throw `ArithmeticException` if any bytes would be lost. `plus`, `minus` and `multipliedBy` check the result for overflow or underflow. `dividedBy` requires a positive divisor and rounds down to a whole byte.

Pass a single `MemorySize` for finite sizes in the engine, parameter, verification, runtime and Spring Security builders. For example, use `memory(MemorySize.ofMiB(64))`. When migrating a count and a runtime-selected unit, wrap the pair in `MemorySize.of(amount, unit)`. Budget and allowance setters also accept the special tokens permitted by their sealed types. Freeze a mutable accumulator with `toImmutable()` before passing it to a builder. The algorithm cost and verification ceiling require whole KiB. A value such as `1 MB` fails exact conversion. Runtime budgets, cache limits and encoded password limits retain byte precision.

In Kotlin, import `com.smushytaco.argonlane.kotlin.*` for `Int` and `Long` literals such as `256.bytes`, `64.MiB` and `1L.GB`. For immutable sizes, `4 * 64.MiB`, `4L * 64.MiB` and `64.MiB * 4` produce the same result. Both operand orders check for negative factors and overflow. For example, `val budget = 4 * (64.MiB + 63.bytes)` includes the alignment overhead for four workspaces with locking off.

Use `+=`, `-=`, `*=` and `/=` to change a mutable accumulator in place, even when declared with `val`. For ordinary arithmetic with a mutable left operand, take a snapshot first, as in `total.toImmutable() + 1.KiB`. An immutable size can already add or subtract a mutable amount on the right. Reverse multiplication accepts only an immutable size.

### Choosing an amount type

`MemoryAmount` is the sealed interface for finite amounts. It exposes conversions, `isZero()`, `isLessThan(other)`, `isGreaterThan(other)`, `toMutable()` and `toImmutable()`. It accepts exactly two implementations.

| Type | Use | Copy behavior |
| --- | --- | --- |
| `MemorySize` | Configuration, report values, keys and shared data | `toImmutable()` returns the same value |
| `MutableMemorySize` | Repeated additions or subtractions in one thread | `toImmutable()` snapshots the current count |

For a finite `MemoryAmount`, `toMutable()` always creates an independent copy. A mutable amount uses identity equality. Compare its snapshot for equality by value. Use one accumulator per thread or synchronize all access externally. Kotlin comparison operators such as `<` and `>=` compare byte counts across both implementations. A lock probe reads a `MemoryAmount` once. Settings and reports require immutable values. Neither `AUTOMATIC` nor `UNLIMITED` represents a finite amount.

```java
var total = MutableMemorySize.zero();
for (var profile : profiles) {
    total.add(Argon2Runtime.workspaceCharge(profile, MemoryLock.OFF));
}
MemorySize budget = total.toImmutable();
total.clear();  // budget still holds the sum
```

```kotlin
val total = "64 MiB".toMutableMemorySize()
total += 63.bytes
total *= 4
val budget = total.toImmutable()
check(budget == "256 MiB + 252 B".toMemorySize())
total -= 252.bytes
total /= 4                       // 64 MiB
```

Both types have `ofBytes(bytes)`, `of(amount, unit)` and the twelve named factories from `ofKB` and `ofKiB` through `ofEB` and `ofEiB`. Every mutable factory returns an independent accumulator. `MutableMemorySize.zero()` and `MutableMemorySize.max()` start at zero and `Long.MAX_VALUE` bytes respectively. The maximum is finite.

`setBytes(bytes)` and `set(amount, unit)` reuse the same accumulator without constructing another size. `set(other)` copies the current byte count. For example, `total.set(2, MemoryUnit.MEBIBYTES).add(overhead)` starts a new calculation. `set`, `setBytes`, `clear`, `add`, `subtract`, `multiply` and `divide` update the receiver and return it for chaining. A failing operation leaves that receiver unchanged. Earlier successful operations in the chain still apply. Arithmetic checks overflow and rejects negative results. Division by a positive integer rounds down to whole bytes, like `MemorySize.dividedBy`. The expression parser requires exact division.

### Consumer input types

If your own builder can read either `MemorySize` or `MutableMemorySize`, choose the narrowest of these sealed input types. For APIs that update an accumulator in place, use [mutable-only settings](#mutable-only-settings). Both conversions preserve the range of settings allowed by the declared input type. Java and Kotlin callers can use these methods directly.

| Consumer parameter | `AUTOMATIC` | `UNLIMITED` | `toImmutable()` | `toMutable()` |
| --- | --- | --- | --- | --- |
| `MemoryAmount` | No | No | `MemorySize` | `MutableMemorySize` |
| `MemoryBudgetInput` | No | Yes | `MemoryBudget` | `MutableMemoryBudget` |
| `MemoryLockAllowanceInput` | Yes | No | `MemoryLockAllowance` | `MutableMemoryLockAllowance` |
| `MemoryBudgetSettingInput` | Yes | Yes | `MemoryBudgetSetting` | `MutableMemoryBudgetSetting` |

`MemoryBudgetSettingInput` is the common parent. An immutable lock allowance is also a valid `MemoryBudgetSetting` because it can only be a finite size or automatic. A budget that might be unlimited cannot serve as a lock allowance. Snapshots preserve special tokens and defer automatic resolution to the receiving builder. Normal setting restrictions still apply, including positive budget sizes.

```java
static Argon2Runtime.Builder configure(
        MemoryBudgetSettingInput workspace,
        MemoryBudgetInput sensitive,
        MemoryLockAllowanceInput allowance) {
    return Argon2Runtime.builder()
            .workspaceMemoryBudget(workspace.toImmutable())
            .sensitiveMemoryBudget(sensitive.toImmutable())
            .memoryLockAllowance(allowance.toImmutable());
}
```

Use `isFinite()`, `isAutomatic()` and `isUnlimited()` to distinguish the three cases. Zero and `MemorySize.MAX` are both finite. All inputs inherit these methods from `MemoryBudgetSettingInput`. Kotlin exposes the predicates as properties. Import `com.smushytaco.argonlane.kotlin.*` for the nullable properties.

| Java | Kotlin | Finite value | Automatic or unlimited |
| --- | --- | --- | --- |
| `finiteAmount()` | `finiteAmountOrNull` | Original amount, including later mutations | Empty optional or `null` |
| `finiteSize()` | `finiteSizeOrNull` | Immutable snapshot of the current count | Empty optional or `null` |
| `toImmutable()` | `toImmutable()` | Immutable snapshot of the current count | Original token |
| `toMutable()` | `toMutable()` | Fresh accumulator, even for a mutable source | Original token |

Java returns `Optional<MemoryAmount>` from `finiteAmount()` and `Optional<MemorySize>` from `finiteSize()`. An existing immutable size is reused. Take a snapshot before storing a mutable amount or sharing its value across threads.

```java
var total = MemorySize.ofMiB(128).toMutable();
MemoryBudgetSettingInput input = total;
var live = input.finiteAmount().orElseThrow();
var saved = input.finiteSize().orElseThrow();
total.add(MemorySize.ofMiB(64));
assert live.toMiBExact() == 192;
assert saved.toMiBExact() == 128;
```

```kotlin
val total = 128.MiB.toMutable()
val input: MemoryBudgetSettingInput = total
val live = input.finiteAmountOrNull
val saved = input.finiteSizeOrNull
total += 64.MiB
check(live?.toBytes() == 192.MiB.toBytes())
check(saved == 128.MiB)

argon2Runtime { workspaceMemoryBudget = input.toImmutable() }.use { runtime ->
    total.clear()
    check(runtime.workspaceMemoryBudget == 192.MiB)
}
```

Java `switch` and Kotlin `when` can cover the broad input with `MemoryAmount`, `Automatic` and `MemoryBudget.Unlimited`. Split `MemoryAmount` into `MemorySize` and `MutableMemorySize` to handle the finite cases separately.

### Mutable-only settings

Use these interfaces when a consumer must be able to modify every finite input in place. The special tokens are immutable singletons. All three interfaces reject `MemorySize` at compile time. Pass `size.toMutable()` to work on an independent copy.

| Consumer parameter | Finite case | `AUTOMATIC` | `UNLIMITED` | `toImmutable()` result |
| --- | --- | --- | --- | --- |
| `MutableMemoryBudget` | `MutableMemorySize` | No | Yes | `MemoryBudget` |
| `MutableMemoryLockAllowance` | `MutableMemorySize` | Yes | No | `MemoryLockAllowance` |
| `MutableMemoryBudgetSetting` | `MutableMemorySize` | Yes | Yes | `MemoryBudgetSetting` |

Each interface also parses text directly. Finite results are independent accumulators. The parser accepts the same expressions and reports the same error positions as `MemorySize.parse`. Only standalone special tokens ignore case and surrounding whitespace. `MutableMemorySize.AUTOMATIC` and `MutableMemorySize.UNLIMITED` refer to the same immutable singletons as their `MemorySize` counterparts. Neither token is a valid input to `MutableMemorySize.parse` itself.

| Java | Kotlin | Accepted special tokens |
| --- | --- | --- |
| `MutableMemoryBudget.parse(text)` | `text.toMutableMemoryBudget()` | `unlimited` |
| `MutableMemoryLockAllowance.parse(text)` | `text.toMutableMemoryLockAllowance()` | `automatic` |
| `MutableMemoryBudgetSetting.parse(text)` | `text.toMutableMemoryBudgetSetting()` | `automatic`, `unlimited` |

```java
var draft = MutableMemoryBudgetSetting.parse("4 * 64 MiB");
if (draft instanceof MutableMemorySize size) {
    size.add(MemorySize.ofBytes(252));
}
var builder = Argon2Runtime.builder().workspaceMemoryBudget(draft.toImmutable());
```

To adjust a caller's budget without changing it, call `toMutable()` first. The copy starts with the current count, even if the caller supplied an accumulator. For `AUTOMATIC` and `UNLIMITED`, both conversions return the same singleton. This example doubles a finite ceiling and leaves an unlimited one unchanged.

```java
static MemoryBudget doubledBudget(MemoryBudgetInput input) {
    MutableMemoryBudget copy = input.toMutable();
    switch (copy) {
        case MutableMemorySize size -> size.multiply(2);
        case MemoryBudget.Unlimited ignored -> { /* No ceiling to scale. */ }
    }
    return copy.toImmutable();
}
```

The Kotlin `finiteAmountOrNull` overload returns `MutableMemorySize?` for all three mutable-only types. Mutating the returned accumulator updates the caller's value. The following function leaves either special token unchanged.

```kotlin
fun addPadding(input: MutableMemoryBudgetSetting) {
    val size = input.finiteAmountOrNull ?: return
    size += 63.bytes
}

val draft = "64 MiB".toMutableMemoryBudget()
addPadding(draft)
val frozen: MemoryBudget = draft.toImmutable()
check(frozen == 64.MiB + 63.bytes)

val automatic = "automatic".toMutableMemoryLockAllowance()
addPadding(automatic)
check(automatic === MutableMemorySize.AUTOMATIC)
```

ArgonLane builders still require immutable settings. Use `toImmutable()` to preserve automatic or unlimited when capturing a setting. Use `finiteSize()` when you only want a number.

### Migrating earlier development builds

`MemorySize.UNLIMITED` now has the declared type `MemoryBudget.Unlimited`, so the same constant works with both immutable and mutable-only budgets. Recompile clients built against the earlier field signature.

Use `memory(MemorySize.ofKiB(64))` or Kotlin `memory = 64.KiB` for the old KiB setter. The corresponding verification setting is `maxMemory`. `Argon2Parameters.DEFAULT_MEMORY` and `RUST_CRYPTO_DEFAULT_MEMORY` are sizes. `Argon2Limits` exposes `DEFAULT_MAX_MEMORY`, `DEFAULT_MAX_PASSWORD_SIZE`, `MIN_MEMORY_PER_LANE` and `MAX_MEMORY`.

| Quantity | Typed access | Numeric boundary |
| --- | --- | --- |
| Requested PHC cost | `memory()` | `memory().toKiBExact()` |
| Verification ceilings | `maxMemory()`, `maxPasswordSize()` | `toKiBExact()` or `toBytes()` |
| Aligned blocks and allocation | `size()`, `allocationSize()` | `toBytes()` |
| Operation and runtime reports | `workspaceSize()`, `chargedMemory()` | `toBytes()` |
| Sensitive reservations | `reservedMemory()` | `toBytes()` |
| Workspace ceiling | `workspaceMemoryBudget()` | Match a finite `MemorySize` before calling `toBytes()` |

Lengths, offsets, block counts and alignment remain numeric. PHC text, native calls, JFR event fields and Micrometer measurements retain their existing units.
