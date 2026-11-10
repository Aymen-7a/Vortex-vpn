---
name: java-android-core-mastery
description: Strict architectural and coding standards for pure, idiomatic Java Android engineering in Vortex VPN — enforcing concurrency safety, ANR prevention, deterministic resource lifecycle, memory-leak prevention, null-safety annotations, and direct ByteBuffer / C++ JNI boundary hygiene.
---

# Java Android Core Mastery (`com.github.vortexvpn`)

## 1. Pure Idiomatic Java Discipline
- **Java-First Codebase**: Write clean, modern, self-contained Java (`Java 17` / Android SDK compatible) across `service`, `tunnel`, `database`, `xrayconfig`, and `ui` packages without introducing unnecessary Kotlin wrappers, coroutines, or external reactive frameworks when standard Java primitives suffice.
- **Immutability & Encapsulation**: Prefer `final` fields, immutable value snapshots, and explicit package-private or private visibility for internal state. Avoid exposing mutable arrays or collections across thread boundaries without defensive copying.
- **Standard Enums & Explicit Types**: Use standard Java `enum` types with explicit state transitions and exhaustive `switch` handling.

## 2. Concurrency, Threading & ANR Prevention
- **Zero Main-Thread Blocking**: Never perform disk I/O, Room SQLite queries, network socket operations, DNS resolution, JNI file wiping, or PBKDF2/HKDF key derivation on the Android UI thread (`Looper.getMainLooper()`).
- **Structured Thread Pools**:
  - Use dedicated, named `ExecutorService` instances (`Executors.newCachedThreadPool` or bounded `ThreadPoolExecutor` with daemon threads and descriptive thread names like `"Vortex-Tunnel-Supervisor"`, `"Vortex-Ssh-Watchdog"`, `"Vortex-Socket-Pump"`).
  - Post UI updates strictly through a single main-thread `Handler(Looper.getMainLooper())` after verifying fragment/activity attachment (`isAdded()`, `!isDetached()`, `!isFinishing()`).
- **Thread-Safe State Synchronization**:
  - Use `AtomicBoolean`, `AtomicLong`, `AtomicInteger`, or `AtomicReference<T>` for lock-free lifecycle flags, byte counters, and active session pointers.
  - Use `volatile` for cross-thread visibility of status fields and socket references.
  - When coordinating multi-step state mutations (e.g., tunnel startup/teardown, reconnect gating, or database profile transitions), guard critical sections with `synchronized` blocks on dedicated `private final Object lock = new Object()` monitors or `ReentrantLock`—never lock on `this` or public class objects where external callers could contend.

## 3. Deterministic Resource Management & Leak Prevention
- **Mandatory `try-with-resources`**:
  - Always wrap `InputStream`, `OutputStream`, `BufferedReader`, `Reader`, `RandomAccessFile`, `ZipInputStream`, `ZipOutputStream`, `Socket`, `ServerSocket`, and `ParcelFileDescriptor` in `try-with-resources` blocks or deterministic `finally { closeQuietly(...); }` blocks.
- **Socket & Descriptor Hygiene**:
  - Before closing a `Socket` on abort or teardown, call `shutdownInput()` / `shutdownOutput()` safely and close in a helper that catches `IOException` quietly so teardown never aborts mid-cleanup.
  - Ensure `ParcelFileDescriptor` instances returned by `VpnService.Builder.establish()` are closed exactly once on service stop or tunnel restart.
- **Zero `Context` or `Activity` Leaks**:
  - Long-lived singletons, background executors, and `VpnService` helpers must hold `context.getApplicationContext()`, never an `Activity`, `Fragment`, or `View` reference.
  - Listeners or callbacks registered from UI components must be unregistered in `onDestroyView()` / `onDestroy()` or held via `WeakReference<T>`.

## 4. Null-Safety & Defensive Boundaries
- **Explicit Annotations**: Annotate parameters, return values, and fields with `@NonNull` and `@Nullable` (`androidx.annotation.*`).
- **Fail-Closed Input Validation**: Validate external inputs (deep links, `.vtx` archives, clipboard URIs, Intent extras, JSON payloads, and JNI byte arrays) at the boundary before parsing or allocating large buffers. Enforce strict size caps to prevent `OutOfMemoryError` or zip-bomb exhaustion.

## 5. Direct `ByteBuffer` & C++ JNI Boundary Discipline
- **Direct Buffer Requirements**:
  - When invoking `GetDirectBufferAddress` in C++ (`libvortex_shield.so`), always allocate with `ByteBuffer.allocateDirect(capacity).order(ByteOrder.BIG_ENDIAN)` (or explicit native order where specified) and verify capacity >= required length on both Java and C++ sides.
- **Zero-Retention Cryptographic Memory**:
  - Never keep sensitive plaintext configs, passwords (`char[]`), or raw 32-byte keys in long-lived `String` objects on the JVM heap.
  - Use `VortexNativeBridge.SplitKeySession` for in-memory keys so 32-byte keys are split into 4 non-linear shares (128 bytes) and wiped in-place immediately.
  - Always wipe temporary `byte[]`, `char[]`, and direct `ByteBuffer` instances inside `finally` blocks using `VortexCryptoEngine.zeroize(...)` / `VortexNativeBridge.zeroizeBuffer(...)`.
