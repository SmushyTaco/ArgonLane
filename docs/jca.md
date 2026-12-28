# Java Cryptography Architecture

[API guide](API.md) | [Runnable JCA example](../examples/src/main/java/example/JcaExample.java)

`Argon2KeySpec.of(password, charset, salt, parameters, length)` and `builder.build(password, charset)` keep a private character copy and apply the chosen encoding when deriving a key.

The optional provider needs [JCE code signing](../CONTRIBUTING.md#provider-signing) on JVMs that enforce provider authentication.

`ArgonLaneProvider.getVersionStr()` reports the Gradle release version of `argonlane-jca`. The Argon2 revision is selected separately in the derivation parameters.

`ArgonLaneProvider` registers `Argon2id`, `Argon2i` and `Argon2d` under both `SecretKeyFactory` and Java 25 `KDF`. `ArgonLaneProvider` can be passed directly without global registration. `Argon2KeySpec` implements `KeySpec`, `AlgorithmParameterSpec`, `Destroyable` and `AutoCloseable`. Its factories copy sensitive inputs. `close()` destroys the spec's copies, while applications own the original password and returned key.

```java
var provider = new ArgonLaneProvider();
try (var spec = Argon2KeySpec.of(password, salt, parameters, 32)) {
    SecretKey key = SecretKeyFactory.getInstance("Argon2id", provider)
        .generateSecret(spec);
    SecretKey aes = KDF.getInstance("Argon2id", provider).deriveKey("AES", spec);
}
```

`parameters()` and `length()` expose the effective configuration. A variable profile defaults to 32 bytes. A fixed profile supplies the length when omitted. Explicit mismatches are rejected. `destroy()` and `close()` are idempotent. `isDestroyed()` and `isClosed()` report the same state. Invalid inputs are translated to `InvalidAlgorithmParameterException` for KDF or `InvalidKeySpecException` for the factory. Execution failures retain the typed cause inside `ProviderException`.

`KDF.deriveData(spec)` returns raw bytes. The reusable builder holds settings, salt and optional borrowed secret and runtime. Supply a `char[]` or `byte[]` to `build(password)`. Each specification owns a copy. Clear caller-owned arrays separately.

```java
var settings = Argon2KeySpec.builder().parameters(parameters).salt(salt).length(32);
try (var spec = settings.build(password)) {
    var key = kdf.deriveKey("AES", spec);
}
```

Reject algorithm mismatches and inconsistent fixed lengths. The SecretKeyFactory yields a RAW Argon2 key. A missing salt raises `IllegalStateException` at build time. Use `withoutSecret()` to clear the builder's borrowed pepper without closing it or modifying existing specifications. Call `defaultLength()` to remove a length override and use the parameter length or 32-byte default. Both direct derivation and KDF check AES (including AESWrap and AESWrapPad) at 16, 24 or 32 bytes, ChaCha20 and ChaCha20-Poly1305 at 32, DES at 8 and DESede or TripleDES at 24. Other nonblank labels pass through. The KDF reports blank labels as `NoSuchAlgorithmException` and invalid sizes as `InvalidAlgorithmParameterException`. Reject attempts to reconstruct a password from a derived key. A plain PBEKeySpec cannot specify memory and lanes. Use the explicit spec. [Java 25 KDF](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/crypto/KDF.html).
