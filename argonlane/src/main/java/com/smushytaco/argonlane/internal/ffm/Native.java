/*
 * Copyright 2026 Nikan Radan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.*;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.internal.runtime.CleanupFailures;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandleProxies;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.Cleaner;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static java.lang.foreign.ValueLayout.*;

/** Loads the verified bridge once and owns its foreign function bindings. */
public final class Native implements NativeProbe.PageLock {
    /** Expected RustCrypto Argon2 dependency version. */
    public static final String RUST_CRYPTO = "0.6.0";
    /** Expected bridge ABI revision. */
    public static final int ABI = BridgeAbi.REVISION;
    private final long pageSize;

    /**
     * Returns the page granularity reported by the native bridge.
     * @return runtime OS page size for isolated sensitive buffers, in bytes
     */
    public long pageSize() {
        return pageSize;
    }
    static final String PLATFORM = platform();
    @SuppressWarnings("java:S3077")
    private static volatile @Nullable Native loaded;
    private static final boolean IMAGE = System.getProperty("org.graalvm.nativeimage.imagecode") != null;
    static final Cleaner CLEANER = Cleaner.create();
    private final SymbolLookup lookup;
    private final MethodHandle pool;
    private final MethodHandle close;
    private final MethodHandle lock;
    private final MethodHandle lockLimits;
    private final MethodHandle run;
    private final MethodHandle verify;
    private final MethodHandle packedRun;
    private final MethodHandle packedVerify;
    private final MethodHandle reserve;
    private final MethodHandle release;
    private final MethodHandle zeroize;
    private final Linker linker = Linker.nativeLinker();

    /**
     * Identifies the running process's C library from its mapped interpreter.
     * Consults the JDK release file only if the mappings are inconclusive and
     * a Java home is available. Standalone native executables may have neither.
     *
     * @param mappings path to the process mappings in procfs
     * @param javaHome supplies the Java home directory, or null when absent
     * @return the Linux resource prefix, defaulting to glibc without either signal
     */
    @SuppressWarnings("java:S1192")
    static String linuxSystem(Path mappings, Supplier<@Nullable String> javaHome) {
        try (var maps = Files.newBufferedReader(mappings, StandardCharsets.ISO_8859_1)) {
            String line;
            while ((line = maps.readLine()) != null) {
                int slash = line.lastIndexOf('/');
                if (slash < 0) continue;
                if (line.startsWith("ld-musl-", slash + 1)) return "linux-musl";
                if (line.startsWith("ld-linux-", slash + 1)) return "linux";
            }
        } catch (IOException _) {
            // Sandboxed JVMs can lack procfs. Fall back to the JDK's build metadata.
        }
        String home = javaHome.get();
        if (home == null || home.isBlank()) return "linux";
        try (var release = Files.newInputStream(Path.of(home, "release"))) {
            var info = new Properties();
            info.load(release);
            if ("musl".equals(info.getProperty("LIBC", "").replace("\"", ""))) return "linux-musl";
        } catch (IOException _) {
            // A custom runtime image need not ship a release file.
        }
        return "linux";
    }

    @SuppressWarnings("java:S1192")
    private static String platform() {
        String os = System.getProperty("os.name", "unknown").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "unknown").toLowerCase(Locale.ROOT);
        String system = switch (os) {
            case "linux" -> linuxSystem(Path.of("/proc/self/maps"), () -> System.getProperty("java.home"));
            case "freebsd" -> os;
            case String name when name.startsWith("windows") -> "windows";
            case String name when name.startsWith("mac") -> "macos";
            default -> "unknown";
        };
        return system
                + "-"
                + switch (arch) {
                    case "amd64", "x86_64" -> "x64";
                    case "aarch64", "arm64" -> "arm64";
                    default -> "unknown";
                };
    }

    /**
     * Checks the platform identifier without loading a bridge.
     *
     * @return whether both OS and architecture are recognized
     */
    public static boolean platformSupported() {
        return !PLATFORM.contains("unknown");
    }

    /**
     * Loads and verifies the native bridge on first use.
     *
     * @return shared bindings
     */
    public static Native get() {
        Native current = loaded;
        if (current != null) return current;
        synchronized (Native.class) {
            if (loaded == null) {
                var event = Events.nativeLoad(PLATFORM, ABI);
                try {
                    loaded = new Native();
                } catch (Argon2Exception e) {
                    throw Events.failure(e);
                } catch (IllegalCallerException | SecurityException _) {
                    throw Events.failure(new NativeAccessException());
                } catch (Throwable e) {
                    if (e instanceof VirtualMachineError fatal) throw fatal;
                    throw Events.failure(new NativeLibraryException(FailureReason.LOADING_FAILED));
                } finally {
                    if (event != null) event.finish(loaded != null);
                }
            }
            return Objects.requireNonNull(loaded);
        }
    }

    private static InputStream resource(String name) {
        var stream = Native.class.getResourceAsStream("/META-INF/argonlane/" + name);
        if (stream == null) throw new NativeLibraryException(FailureReason.TARGET_MISSING);
        return stream;
    }

    /**
     * Reads one property table from the bundled native resources.
     *
     * @param name resource name relative to the native resource directory
     * @return the properties from this resource alone
     * @throws NativeLibraryException if the resource is missing
     * @throws IOException if reading or closing the stream fails
     * @throws IllegalArgumentException if a Unicode escape is malformed
     */
    private static Properties loadProperties(String name) throws IOException {
        var properties = new Properties();
        try (var in = resource(name)) {
            properties.load(in);
        }
        return properties;
    }

    /**
     * Hashes the extracted file with a bounded buffer before loading it.
     *
     * @param path extracted native library
     * @return lowercase SHA-256 hex digest
     * @throws IOException if the file cannot be read completely
     * @throws NoSuchAlgorithmException if SHA-256 is unavailable
     */
    public static String libraryDigest(Path path) throws IOException, NoSuchAlgorithmException {
        var digest = MessageDigest.getInstance("SHA-256");
        try (var input = Files.newInputStream(path)) {
            byte[] buffer = new byte[16 * 1024];
            for (int count; (count = input.read(buffer)) != -1; )
                digest.update(buffer, 0, count);
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /**
     * Checks both halves of the bridge handshake before binding operational symbols.
     * @param packed revision in the high word and workspace alignment in the low word
     * @throws NativeLibraryVersionException if either field differs from the Java contract
     */
    static void requireAbi(long packed) {
        if (packed != ((long) ABI << 32 | Argon2Blocks.BLOCK_ALIGNMENT))
            throw new NativeLibraryVersionException();
    }

    @SuppressWarnings("java:S5443")
    private Native() throws Throwable {
        if (!Native.class.getModule().isNativeAccessEnabled())
            throw new NativeAccessException();
        var versions = loadProperties("versions.properties");
        if (!Integer.toString(ABI).equals(versions.getProperty("abi"))
                || !RUST_CRYPTO.equals(versions.getProperty("rustcrypto")))
            throw new NativeLibraryVersionException();
        var hashes = loadProperties("digests");
        String file = System.mapLibraryName("argonlane");
        String entry = PLATFORM + "/" + file;
        String expected = hashes.getProperty(entry);
        if (expected == null) throw new NativeLibraryException(FailureReason.TARGET_MISSING);
        Path dir = Files.createTempDirectory("argonlane-");
        Path path = dir.resolve(file);
        try {
            try (var in = resource(entry)) {
                Files.copy(in, path);
            }
            if (!libraryDigest(path).equals(expected))
                throw new NativeLibraryIntegrityException();
            lookup = SymbolLookup.libraryLookup(path, IMAGE ? Arena.global() : Arena.ofAuto());
        } finally {
            try {
                Files.deleteIfExists(path);
                Files.deleteIfExists(dir);
            } catch (IOException _) {
                dir.toFile().deleteOnExit();
                path.toFile().deleteOnExit();
            }
        }
        requireAbi((long) bind("al_abi", JAVA_LONG).invokeExact());
        pageSize = (long) bind("al_page_size", JAVA_LONG).invokeExact();
        if (pageSize < 1024 || pageSize > Buffers.LOCK_ALIGNMENT || Long.bitCount(pageSize) != 1)
            throw new NativeLibraryVersionException();
        pool = bind("al_pool", ADDRESS, JAVA_INT);
        close = bind("al_close", JAVA_INT, ADDRESS);
        lock = bind("al_lock", JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT);
        lockLimits = bind("al_lock_limits", JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT);
        reserve = bind("al_reserve", JAVA_LONG, JAVA_LONG);
        release = bind("al_release", JAVA_INT, JAVA_LONG, JAVA_LONG);
        zeroize = bind("al_zeroize", JAVA_INT, ADDRESS, JAVA_LONG);
        packedRun = packedBinding("al_packed");
        packedVerify = packedBinding("al_verify_packed");
        verify = bind("al_verify", JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT,
                JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG,
                ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
        run = bind("al_run", JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT,
                JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG,
                ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
    }

    private MethodHandle packedBinding(String name) {
        return bind(name, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT,
                JAVA_INT, ADDRESS, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
    }

    /**
     * Creates a confined arena for aligned private Argon2 scratch. Scope invalidation
     * precedes deallocation. The caller is responsible for erasing the staging area.
     * @return a confined arena for one allocation
     */
    public static Arena scratchArena() {
        return get().new Scratch();
    }

    /** Never publish a global-scope view or accept a release address from the caller. */
    private final class Scratch implements Arena {
        private final Thread thread = Thread.currentThread();
        private final Arena owner = Arena.ofConfined();
        private long base;
        private long size;

        @Override
        public MemorySegment.Scope scope() {
            return owner.scope();
        }

        @Override
        public MemorySegment allocate(long bytes, long alignment) {
            if (bytes <= 0 || alignment != Argon2Blocks.BLOCK_ALIGNMENT)
                throw new IllegalArgumentException("Expected an aligned workspace");
            if (thread != Thread.currentThread() || base != 0 || !scope().isAlive())
                throw new IllegalStateException("Unavailable scratch arena");
            size = bytes;
            try {
                base = (long) reserve.invokeExact(bytes);
                if (base == 0) throw new MemoryAllocationException();
                // Expose only the allocated range, tied to the same thread and lifetime as the owner.
                return MemorySegment.ofAddress(base).reinterpret(bytes, owner, null);
            } catch (Throwable e) {
                throw failed(e);
            }
        }

        @Override
        public void close() {
            owner.close();
            if (base == 0) return;
            long address = base;
            base = 0;
            try {
                int code = (int) release.invokeExact(address, size);
                if (code != 0) throw new NativeExecutionException(reason(code));
            } catch (Throwable e) {
                throw failed(e);
            }
        }
    }

    /** Bound only after integrity, version and symbol checks have succeeded. */
    MethodHandle zeroizer() {
        return zeroize;
    }

    private MethodHandle bind(String symbol, MemoryLayout result, MemoryLayout... args) {
        return linker.downcallHandle(
                lookup.find(symbol)
                        .orElseThrow(NativeLibraryVersionException::new),
                FunctionDescriptor.of(result, args));
    }

    private static RuntimeException failed(Throwable e) {
        return switch (e) {
            case Error error -> throw error;
            case Argon2Exception failure -> Events.failure(failure);
            case RuntimeException re -> re;
            default -> Events.failure(new NativeExecutionException(FailureReason.NATIVE_CALL));
        };
    }

    /**
     * Creates a native worker pool.
     *
     * @param workers requested worker count
     * @return opaque pool handle
     */
    public MemorySegment pool(int workers) {
        try {
            var handle = (MemorySegment) pool.invokeExact(workers);
            if (handle.address() == 0)
                throw new NativeExecutionException(FailureReason.WORKER_FAILURE);
            return handle;
        } catch (Throwable e) {
            throw failed(e);
        }
    }

    /**
     * Transfers a fresh handle to its owner, returning its idempotent explicit release action.
     * The fallback must hold the native close symbol alive without rooting the application
     * class loader through a library-defined callback. Native Image has a fixed class universe.
     *
     * @param owner worker group that must remain reachable during every use
     * @param handle newly allocated worker pool
     * @return release action which reports native shutdown failures
     */
    @SuppressWarnings("java:S1181")
    public Runnable manage(Object owner, MemorySegment handle) {
        AtomicInteger status;
        Cleaner.Cleanable cleanup;
        try {
            status = new AtomicInteger(-1);
            Runnable action;
            if (IMAGE) {
                action = () -> {
                    close(handle);
                    status.set(0);
                };
            } else {
                // Only JDK types are reachable from the cleaner: a bound downcall and its result.
                var save = MethodHandles.publicLookup().findVirtual(AtomicInteger.class, "set",
                        MethodType.methodType(void.class, int.class)).bindTo(status);
                action = MethodHandleProxies.asInterfaceInstance(Runnable.class,
                        MethodHandles.filterReturnValue(close.bindTo(handle), save));
            }
            cleanup = CLEANER.register(owner, action);
        } catch (Throwable failure) {
            // Release directly even if registration failed while allocating the cleanup action.
            try {
                close(handle);
            } catch (RuntimeException | Error cleanupFailure) {
                throw registrationFailure(failure, cleanupFailure);
            }
            throw failed(failure);
        }
        return () -> {
            cleanup.clean();
            if (status.get() != 0)
                throw new Argon2Exception(FailureStage.CLEANUP, FailureReason.NATIVE_PANIC);
        };
    }

    /**
     * Attaches a failed release to the exception the caller actually receives. Checked
     * registration failures are translated by the same boundary as other native calls.
     *
     * @param failure cleaner registration failure
     * @param cleanup failure releasing the unregistered handle
     * @return the original or translated runtime exception
     * @throws Error if registration failed with an error
     */
    @SuppressWarnings("ThrowableNotThrown")
    static RuntimeException registrationFailure(Throwable failure, Throwable cleanup) {
        if (failure instanceof Error fatal) {
            CleanupFailures.combine(fatal, cleanup);
            throw fatal;
        }
        var primary = failed(failure);
        CleanupFailures.combine(primary, cleanup);
        return primary;
    }

    /**
     * Releases a worker pool after its last operation.
     *
     * @param handle pool handle
     */
    public void close(MemorySegment handle) {
        try {
            int status = (int) close.invokeExact(handle);
            if (status != 0)
                throw new Argon2Exception(FailureStage.CLEANUP, FailureReason.NATIVE_PANIC);
        } catch (Throwable e) {
            throw failed(e);
        }
    }

    /**
     * Changes the page lock on a native region.
     *
     * @param memory target region
     * @param acquire true to lock, false to unlock
     * @return whether the native operation succeeded
     */
    public boolean lock(MemorySegment memory, boolean acquire) {
        return lockResult(memory, acquire).succeeded();
    }

    /**
     * Releases locked pages during explicit cleanup and reports a failed unlock.
     * @param memory live region whose lock was acquired successfully
     * @throws MemoryLockException if the operating system refuses the unlock
     */
    public void unlockOrThrow(MemorySegment memory) {
        var result = lockResult(memory, false);
        if (!result.succeeded()) throw Events.failure(new MemoryLockException(FailureStage.CLEANUP, result));
    }

    /**
     * Issues one page operation and preserves the OS result.
     * @param memory live region
     * @param acquire true to lock, false to unlock
     * @return result of this call
     */
    @Override
    public MemoryLockResult lockResult(MemorySegment memory, boolean acquire) {
        try {
            int code = (int) lock.invokeExact(memory, memory.byteSize(), acquire ? 1 : 0);
            var result = LockErrors.classify(PLATFORM, code);
            return acquire && code != 0 ? LockLimitCoordinator.lockFailure(memory.byteSize(), result) : result;
        } catch (Throwable e) {
            throw failed(e);
        }
    }

    /** Queries or updates the working set or Unix locked-memory limits. */
    MemoryLockResult lockLimits(MemorySegment limits, boolean write) {
        try {
            int result = (int) lockLimits.invokeExact(limits, limits.byteSize(), write ? 1 : 0);
            return LockErrors.classify(PLATFORM, result);
        } catch (Throwable e) {
            throw failed(e);
        }
    }

    /** Bound downcall that keeps the bridge alive without retaining this loader. */
    MethodHandle unlockAction(MemorySegment memory) {
        return MethodHandles.insertArguments(lock, 0, memory, memory.byteSize(), 0)
                .asType(MethodType.methodType(void.class));
    }

    // ABI status codes are stable even when Java enum constants are reordered.
    static FailureReason reason(int code) {
        return switch (code) {
            case 1 -> FailureReason.INVALID_BUFFER;
            case 2 -> FailureReason.AD_TOO_LONG;
            case 3 -> FailureReason.ALGORITHM_INVALID;
            case 4 -> FailureReason.INVALID_BASE64;
            case 5 -> FailureReason.KEY_ID_TOO_LONG;
            case 6 -> FailureReason.MEMORY_TOO_LITTLE;
            case 7 -> FailureReason.MEMORY_TOO_MUCH;
            case 8 -> FailureReason.OUTPUT_TOO_SHORT;
            case 9 -> FailureReason.OUTPUT_TOO_LONG;
            case 10 -> FailureReason.PASSWORD_TOO_LONG;
            case 11 -> FailureReason.SALT_TOO_SHORT;
            case 12 -> FailureReason.SALT_TOO_LONG;
            case 13 -> FailureReason.SECRET_TOO_LONG;
            case 14 -> FailureReason.THREADS_TOO_FEW;
            case 15 -> FailureReason.THREADS_TOO_MANY;
            case 16 -> FailureReason.TIME_TOO_SMALL;
            case 17 -> FailureReason.VERSION_INVALID;
            case 18 -> FailureReason.OUT_OF_MEMORY;
            case 99 -> FailureReason.NATIVE_PANIC;
            default -> FailureReason.NATIVE_CALL;
        };
    }

    /**
     * Derives directly into the final field of a packed native buffer.
     * Only the workspace prefix is passed when staging shares the allocation.
     *
     * @param handle worker pool handle
     * @param p algorithm and costs
     * @param block fixed-size temporary area with input, salt, output and a spare byte
     * @param passwordLength password length in bytes
     * @param saltLength salt length in bytes
     * @param outputLength requested tag length in bytes
     * @param workspace native allocation beginning at the first aligned scratch block
     * @param capacity workspace bytes excluding any trailing temporary area
     * @throws IllegalArgumentException if the workspace prefix exceeds the allocation
     * @throws NativeExecutionException if the native operation fails
     */
    public void packed(MemorySegment handle, Argon2Parameters p, MemorySegment block,
            long passwordLength, long saltLength, long outputLength, MemorySegment workspace, long capacity) {
        packedCall(packedRun, handle, p, block, passwordLength, saltLength, outputLength, workspace, capacity);
    }

    /**
     * Compares a tag in the private staging area without materializing the result in Java.
     * @param handle leased worker pool
     * @param p validated algorithm and costs
     * @param block password, salt, result space, expected tag and spare byte
     * @param passwordLength password bytes
     * @param saltLength salt bytes
     * @param tagLength length of each tag
     * @param workspace aligned scratch allocation
     * @param capacity usable workspace prefix
     * @return true for a matching tag, false for a completed mismatch
     */
    public boolean verifyPacked(MemorySegment handle, Argon2Parameters p, MemorySegment block,
            long passwordLength, long saltLength, long tagLength, MemorySegment workspace, long capacity) {
        return packedCall(packedVerify, handle, p, block, passwordLength, saltLength, tagLength, workspace, capacity);
    }

    private boolean packedCall(MethodHandle method, MemorySegment handle, Argon2Parameters p, MemorySegment block,
            long passwordLength, long saltLength, long outputLength, MemorySegment workspace, long capacity) {
        if (capacity <= 0 || capacity > workspace.byteSize())
            throw new IllegalArgumentException("Invalid workspace prefix");
        try {
            int code = (int) method.invokeExact(handle, p.algorithm().id(), p.version().number(),
                    (int) p.memory().toKiB(), (int) p.iterations(), p.parallelism(), block, block.byteSize(),
                    passwordLength, saltLength, outputLength, workspace, capacity);
            if (code == -1 && method == packedVerify) return false;
            if (code != 0) throw new NativeExecutionException(reason(code));
            return true;
        } catch (Throwable e) {
            throw failed(e);
        }
    }

    /**
     * Derives and checks a full tag in one native call, including keyed or contextual inputs.
     * @param handle leased worker pool
     * @param p effective parameters
     * @param password encoded input
     * @param salt salt bytes
     * @param key optional secret
     * @param data associated data
     * @param candidate temporary writable tag
     * @param workspace exact scratch blocks
     * @param expected read-only expected bytes
     * @return whether the derived bytes match
     */
    public boolean verify(MemorySegment handle, Argon2Parameters p, MemorySegment password,
            MemorySegment salt, MemorySegment key, MemorySegment data, MemorySegment candidate,
            MemorySegment workspace, MemorySegment expected) {
        try {
            int code = (int) verify.invokeExact(handle, p.algorithm().id(), p.version().number(),
                    (int) p.memory().toKiB(), (int) p.iterations(), p.parallelism(),
                    password, password.byteSize(), salt, salt.byteSize(), key, key.byteSize(),
                    data, data.byteSize(), candidate, candidate.byteSize(), workspace, workspace.byteSize(),
                    expected, expected.byteSize());
            if (code == -1) return false;
            if (code != 0) throw new NativeExecutionException(reason(code));
            return true;
        } catch (Throwable e) {
            throw failed(e);
        }
    }

    /**
     * Invokes Argon2 with validated native segments and translates the result status.
     *
     * @param handle worker pool handle
     * @param p algorithm and costs
     * @param password input bytes
     * @param salt salt bytes
     * @param key optional secret bytes
     * @param data public associated data
     * @param out output segment
     * @param workspace scratch blocks
     */
    public void run(
            MemorySegment handle,
            Argon2Parameters p,
            MemorySegment password,
            MemorySegment salt,
            MemorySegment key,
            MemorySegment data,
            MemorySegment out,
            MemorySegment workspace) {
        try {
            int code =
                    (int)
                            run.invokeExact(
                                    handle,
                                    p.algorithm().id(),
                                    p.version().number(),
                                    (int) p.memory().toKiB(),
                                    (int) p.iterations(),
                                    p.parallelism(),
                                    password,
                                    password.byteSize(),
                                    salt,
                                    salt.byteSize(),
                                    key,
                                    key.byteSize(),
                                    data,
                                    data.byteSize(),
                                    out,
                                    out.byteSize(),
                                    workspace,
                                    workspace.byteSize());
            if (code != 0) throw new NativeExecutionException(reason(code));
        } catch (Throwable e) {
            throw failed(e);
        }
    }
}
