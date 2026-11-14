import com.google.gms.googleservices.GoogleServicesPlugin.MissingGoogleServicesStrategy
import java.io.File
import java.security.MessageDigest

val vortexCoreOutputDir = layout.buildDirectory.dir("generated/jniLibs")

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
  alias(libs.plugins.google.devtools.ksp)
  alias(libs.plugins.secrets)
  alias(libs.plugins.google.services)
}

android {
  namespace = "com.github.vortexvpn"
  compileSdk { version = release(36) { minorApiLevel = 1 } }

  defaultConfig {
    applicationId = "com.github.vortexvpn"
    minSdk = 28
    targetSdk = 36
    // Local baseline: 72. Official GitHub signed builds use a monotonically increasing
    // VORTEX_VERSION_CODE derived from the release workflow run number.
    versionCode = System.getenv("VORTEX_VERSION_CODE")?.toIntOrNull() ?: 72
    versionName = "2.0.22"

    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
  }

  // Do not remove or modify these signingConfigs. They are necessary for building, installing,
  // and updating Android apps in AI Studio.
  signingConfigs {
    create("release") {
      val keystorePath = System.getenv("KEYSTORE_PATH") ?: "${rootDir}/my-upload-key.jks"
      storeFile = file(keystorePath)
      storePassword = System.getenv("STORE_PASSWORD")
      keyAlias = "upload"
      keyPassword = System.getenv("KEY_PASSWORD")
    }
    create("debugConfig") {
      storeFile = file("${rootDir}/debug.keystore")
      storePassword = "android"
      keyAlias = "androiddebugkey"
      keyPassword = "android"
    }
  }

  buildTypes {
    release {
      isCrunchPngs = false
      isMinifyEnabled = false
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      // Do not remove or modify this signingConfig assignment. It is necessary for Android apps in
      // AI Studio.
      signingConfig = signingConfigs.getByName("release")
    }
    debug {
      // Debug builds are a separate Android application. An ephemeral debug key must
      // NEVER collide with the installable, permanently signed com.github.vortexvpn.
      applicationIdSuffix = ".debug"
      versionNameSuffix = "-debug"
      // Do not remove or modify this signingConfig assignment. It is necessary for Android apps in
      // AI Studio.
      signingConfig = signingConfigs.getByName("debugConfig")
    }
  }
  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }
  buildFeatures {
    compose = true
    buildConfig = true
  }
  sourceSets {
    getByName("main") {
      jniLibs.srcDir(vortexCoreOutputDir.get().asFile)
    }
  }
  packaging {
    jniLibs {
      keepDebugSymbols.add("**/*.so")
      useLegacyPackaging = true
    }
  }
  testOptions {
    unitTests {
      isIncludeAndroidResources = true
      // Robolectric downloads the Android platform jar lazily during test runtime.
      // Pin the resolver to Maven Central so local and CI runs use the same source.
      all {
        it.systemProperty("robolectric.dependency.repo.url", "https://repo.maven.apache.org/maven2")
      }
    }
  }
  lint {
    abortOnError = false
    checkReleaseBuilds = false
  }
  dependenciesInfo {
    includeInApk = false
    includeInBundle = true
  }
}

rootProject.file(".env.example").let {
  if (!it.exists()) {
    it.writeText("# Vortex VPN environment configuration\n")
  }
}

// Configure the Secrets Gradle Plugin to use .env and .env.example files
// to match the convention used in Web projects.
secrets {
  propertiesFileName = if (rootProject.file(".env").exists()) ".env" else ".env.example"
  defaultPropertiesFileName = ".env.example"
  ignoreList.add("FIREBASE_APPCHECK_DEBUG_TOKEN")
}

googleServices { missingGoogleServicesStrategy = MissingGoogleServicesStrategy.WARN }

dependencies {
  implementation(platform(libs.androidx.compose.bom))
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.camera.camera2)
  implementation(libs.androidx.camera.core)
  implementation(libs.androidx.camera.lifecycle)
  implementation(libs.androidx.camera.view)
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  implementation(libs.androidx.room.ktx)
  implementation(libs.androidx.room.runtime)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  implementation(libs.okhttp)

  implementation("com.google.guava:guava:33.3.1-android")
  implementation("com.google.code.gson:gson:2.11.0")
  implementation("androidx.appcompat:appcompat:1.7.0")
  implementation("com.google.android.material:material:1.12.0")
  implementation("androidx.activity:activity:1.10.1")
  implementation("androidx.constraintlayout:constraintlayout:2.2.1")
  implementation("androidx.work:work-runtime:2.10.0")
  implementation("androidx.preference:preference:1.2.1")
  implementation("commons-io:commons-io:2.17.0")
  implementation("androidx.recyclerview:recyclerview:1.4.0")
  implementation("org.apache.commons:commons-collections4:4.4")
  implementation("com.google.zxing:core:3.5.3")
  implementation("com.google.code.findbugs:jsr305:3.0.2")
  implementation("com.github.mwiede:jsch:0.2.21")
  implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")

  testImplementation(libs.androidx.compose.ui.test.junit4)
  testImplementation(libs.androidx.core)
  testImplementation(libs.androidx.junit)
  testImplementation(libs.junit)
  testImplementation(libs.kotlinx.coroutines.test)
  testImplementation(libs.robolectric)
  androidTestImplementation(platform(libs.androidx.compose.bom))
  androidTestImplementation(libs.androidx.compose.ui.test.junit4)
  androidTestImplementation(libs.androidx.espresso.core)
  androidTestImplementation(libs.androidx.junit)
  androidTestImplementation(libs.androidx.runner)
  debugImplementation(libs.androidx.compose.ui.test.manifest)
  debugImplementation(libs.androidx.compose.ui.tooling)
  "ksp"(libs.androidx.room.compiler)
}

val nativeVortexCoreSrcDir = rootProject.file("native/libxivpn")
val generatedJniLibsDirFile = vortexCoreOutputDir.get().asFile
val defaultReleaseKeystoreFile = file("${rootDir}/my-upload-key.jks")

val buildVortexCore by tasks.registering {
  val srcDir = nativeVortexCoreSrcDir
  val outputRoot = generatedJniLibsDirFile
  inputs.dir(File(srcDir, "overlays"))
  inputs.files(
    File(srcDir, "build.sh"),
    File(srcDir, "go.mod"),
    File(srcDir, "go.sum"),
    File(srcDir, "main.go"),
    File(srcDir, "libxivpn.go"),
    File(srcDir, "goruntime-boottime-over-monotonic.diff")
  )
  outputs.files(
    File(outputRoot, "arm64-v8a/libvortexcore.so"),
    File(outputRoot, "x86_64/libvortexcore.so"),
    File(outputRoot, "armeabi-v7a/libvortexcore.so")
  )

  doLast {
    if (!srcDir.isDirectory || !File(srcDir, "go.mod").isFile || !File(srcDir, "main.go").isFile || !File(srcDir, "libxivpn.go").isFile) {
      throw GradleException("VortexCore Go source directory missing or incomplete at: ${srcDir.absolutePath}")
    }
    val candidates = mutableListOf<File>()
    System.getenv("NDK")?.takeIf { it.isNotBlank() }?.let { candidates.add(File(it)) }
    listOf("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME").forEach { envKey ->
      System.getenv(envKey)?.takeIf { it.isNotBlank() }?.let { ndkRoot ->
        candidates.add(File(ndkRoot, "toolchains/llvm/prebuilt/linux-x86_64"))
      }
    }
    val sdkRoot = System.getenv("ANDROID_SDK_ROOT")?.takeIf { it.isNotBlank() }
      ?: System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }
      ?: "/opt/android/sdk"
    candidates.add(File(sdkRoot, "ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64"))
    val ndkParent = File(sdkRoot, "ndk")
    if (ndkParent.isDirectory) {
      ndkParent.listFiles()
        ?.filter { it.isDirectory }
        ?.sortedByDescending { it.name }
        ?.forEach { dir ->
          candidates.add(File(dir, "toolchains/llvm/prebuilt/linux-x86_64"))
        }
    }
    val ndkToolchain = candidates.firstOrNull { File(it, "bin/aarch64-linux-android21-clang").canExecute() }
      ?: throw GradleException(
        "Android NDK LLVM toolchain not found. Install NDK 27.0.12077973 or set NDK=/path/to/ndk/toolchains/llvm/prebuilt/linux-x86_64."
      )

    val requiredAbis = listOf(
      Triple("arm64-v8a", "arm64", "aarch64-linux-android"),
      Triple("x86_64", "amd64", "x86_64-linux-android"),
      Triple("armeabi-v7a", "arm", "armv7a-linux-androideabi")
    )

    val buildScript = File(srcDir, "build.sh")
    if (!buildScript.isFile) {
      throw GradleException("VortexCore build script missing at: ${buildScript.absolutePath}")
    }
    buildScript.setExecutable(true, false)

    for ((abiName, goArch, targetTriple) in requiredAbis) {
      val ccBin = File(ndkToolchain, "bin/${targetTriple}21-clang")
      val cxxBin = File(ndkToolchain, "bin/${targetTriple}21-clang++")
      if (!ccBin.canExecute() || !cxxBin.canExecute()) {
        throw GradleException("Missing NDK clang compiler for ABI $abiName at: ${ccBin.absolutePath}")
      }
      val proc = ProcessBuilder("bash", buildScript.absolutePath, abiName, "patch", outputRoot.absolutePath)
        .directory(srcDir)
        .redirectErrorStream(true)
      val env = proc.environment()
      env["NDK"] = ndkToolchain.absolutePath
      env["GOOS"] = "android"
      env["GOARCH"] = goArch
      env["CGO_ENABLED"] = "1"
      env["CC"] = ccBin.absolutePath
      env["CXX"] = cxxBin.absolutePath

      val started = proc.start()
      val output = started.inputStream.bufferedReader().readText()
      val exitCode = started.waitFor()
      if (exitCode != 0) {
        throw GradleException("buildVortexCore failed for ABI $abiName (exit code $exitCode):\n$output")
      }

      val builtSo = File(outputRoot, "$abiName/libvortexcore.so")
      if (!builtSo.isFile || builtSo.length() <= 64L) {
        throw GradleException("buildVortexCore did not produce a valid binary at: ${builtSo.absolutePath}")
      }
      // Verify ELF magic header (0x7F 'E' 'L' 'F')
      val header = ByteArray(4)
      builtSo.inputStream().use { it.read(header) }
      if (header[0] != 0x7F.toByte() || header[1] != 'E'.code.toByte() || header[2] != 'L'.code.toByte() || header[3] != 'F'.code.toByte()) {
        throw GradleException("Invalid ELF header in generated binary: ${builtSo.absolutePath}")
      }
    }
  }
}

val generatePolymorphicShield by tasks.registering {
  val cppHeaderFile = layout.projectDirectory.file("src/main/cpp/vortex_generated_polymorphic.h").asFile
  val javaGenFile = layout.projectDirectory.file("src/main/java/com/github/vortexvpn/service/sharing/VortexPolymorphicGenerated.java").asFile
  val cppSourceFile = layout.projectDirectory.file("src/main/cpp/vortex_shield_jni.cpp").asFile
  val testJniDir = layout.projectDirectory.dir("src/test/jniLibs").asFile
  val outputRoot = generatedJniLibsDirFile

  doLast {
    val rawSecret = System.getenv("VORTEX_BUILD_SECRET_HEX")?.trim()?.takeIf { it.isNotEmpty() }
      ?: "Local-Dev-Fallback-Seed"
    val buildTimestampMs = System.getenv("VORTEX_BUILD_TIMESTAMP_MS")?.trim()?.toLongOrNull()
      ?: 1761955200000L // Baseline 2025-11-01T00:00:00Z floor

    val deriveBlock = { domain: String, index: Int ->
      val md = MessageDigest.getInstance("SHA-256")
      md.update("VORTEX-SHIELD-V4-POLYMORPHIC|".toByteArray(Charsets.UTF_8))
      md.update(rawSecret.toByteArray(Charsets.UTF_8))
      md.update("|".toByteArray(Charsets.UTF_8))
      md.update(domain.toByteArray(Charsets.UTF_8))
      md.update(byteArrayOf((index shr 24).toByte(), (index shr 16).toByte(), (index shr 8).toByte(), index.toByte()))
      md.digest()
    }

    val readUint32BE = { b: ByteArray, off: Int ->
      ((b[off].toInt() and 0xFF) shl 24) or
        ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or
        (b[off + 3].toInt() and 0xFF)
    }

    val arxBlockA = deriveBlock("ARX-TABLE-A", 1)
    val arxBlockB = deriveBlock("ARX-TABLE-B", 2)
    val mbaBlock = deriveBlock("MBA-CONSTANTS", 3)
    val buildSeedDigest = deriveBlock("BUILD-SEED-KEY", 4)

    val arxA = IntArray(8) { i -> readUint32BE(arxBlockA, i * 4) }
    val arxB = IntArray(8) { i -> readUint32BE(arxBlockB, i * 4) }
    val mbaKey1 = readUint32BE(mbaBlock, 0)
    val mbaKey2 = readUint32BE(mbaBlock, 4)
    val mbaXorMask = readUint32BE(mbaBlock, 8) or 1

    // Generate deterministic nonlinear 256-byte S-Box bijection from VORTEX_BUILD_SECRET_HEX
    val sbox = IntArray(256) { it }
    var streamIdx = 0
    var entropyPool = deriveBlock("SBOX-STREAM", streamIdx++)
    var poolPos = 0
    for (i in 255 downTo 1) {
      if (poolPos >= entropyPool.size) {
        entropyPool = deriveBlock("SBOX-STREAM", streamIdx++)
        poolPos = 0
      }
      val randVal = (entropyPool[poolPos++].toInt() and 0xFF) +
        ((entropyPool[poolPos % entropyPool.size].toInt() and 0xFF) shl 8)
      val j = randVal % (i + 1)
      val tmp = sbox[i]
      sbox[i] = sbox[j]
      sbox[j] = tmp
    }
    // Ensure no fixed points where sbox[0] == 0 if possible
    if (sbox[0] == 0) {
      val tmp = sbox[0]
      sbox[0] = sbox[1]
      sbox[1] = tmp
    }
    val invSbox = IntArray(256)
    for (i in 0..255) {
      invSbox[sbox[i]] = i
    }

    val formatHexU32 = { v: Int -> "0x" + Integer.toUnsignedString(v, 16).uppercase().padStart(8, '0') + "u" }
    val formatJavaHex32 = { v: Int -> "0x" + Integer.toUnsignedString(v, 16).uppercase().padStart(8, '0') }
    val formatHexU8 = { v: Int -> "0x" + (v and 0xFF).toString(16).uppercase().padStart(2, '0') + "u" }
    val formatJavaByte = { v: Int -> "(byte) 0x" + (v and 0xFF).toString(16).uppercase().padStart(2, '0') }

    cppHeaderFile.parentFile.mkdirs()
    val headerContent = buildString {
      appendLine("// AUTO-GENERATED BY GRADLE (generatePolymorphicShield) — DO NOT COMMIT")
      appendLine("#ifndef VORTEX_GENERATED_POLYMORPHIC_H")
      appendLine("#define VORTEX_GENERATED_POLYMORPHIC_H")
      appendLine("#include <stdint.h>")
      appendLine()
      appendLine("#define VORTEX_BUILD_TIMESTAMP_MS (${buildTimestampMs}LL)")
      appendLine("#define VORTEX_MBA_KEY_1 (${formatHexU32(mbaKey1)})")
      appendLine("#define VORTEX_MBA_KEY_2 (${formatHexU32(mbaKey2)})")
      appendLine("#define VORTEX_MBA_XOR_MASK (${formatHexU32(mbaXorMask)})")
      appendLine()
      appendLine("static const uint32_t VORTEX_POLYMORPHIC_ARX_A[8] = {")
      appendLine("    " + arxA.joinToString(", ") { formatHexU32(it) })
      appendLine("};")
      appendLine()
      appendLine("static const uint32_t VORTEX_POLYMORPHIC_ARX_B[8] = {")
      appendLine("    " + arxB.joinToString(", ") { formatHexU32(it) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_BUILD_SECRET_DIGEST[32] = {")
      appendLine("    " + buildSeedDigest.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_POLYMORPHIC_SBOX[256] = {")
      for (row in 0 until 16) {
        val slice = (0 until 16).map { col -> formatHexU8(sbox[row * 16 + col]) }.joinToString(", ")
        appendLine("    $slice" + if (row < 15) "," else "")
      }
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_POLYMORPHIC_INV_SBOX[256] = {")
      for (row in 0 until 16) {
        val slice = (0 until 16).map { col -> formatHexU8(invSbox[row * 16 + col]) }.joinToString(", ")
        appendLine("    $slice" + if (row < 15) "," else "")
      }
      appendLine("};")
      appendLine()
      appendLine("// Mixed Boolean-Arithmetic (MBA) non-linear obfuscated combiner:")
      appendLine("// Identity 1: (x ^ y) == (x | y) - (x & y)")
      appendLine("// Identity 2: (x + y) == (x ^ y) + 2 * (x & y)")
      appendLine("static inline uint32_t vortex_mba_combine(uint32_t x, uint32_t y, uint32_t round_idx) {")
      appendLine("    uint32_t k1 = VORTEX_MBA_KEY_1 ^ (round_idx * 0x9E3779B9u);")
      appendLine("    uint32_t k2 = VORTEX_MBA_KEY_2 + (round_idx * 0x85EBCA6Bu);")
      appendLine("    uint32_t xor_xy = (x | y) - (x & y);")
      appendLine("    uint32_t sum_xk1 = (xor_xy ^ k1) + ((xor_xy & k1) << 1);")
      appendLine("    uint32_t mba_term = ((sum_xk1 | k2) - (sum_xk1 & ~k2)) ^ VORTEX_MBA_XOR_MASK;")
      appendLine("    return mba_term;")
      appendLine("}")
      appendLine()
      appendLine("#endif // VORTEX_GENERATED_POLYMORPHIC_H")
    }
    cppHeaderFile.writeText(headerContent, Charsets.UTF_8)

    javaGenFile.parentFile.mkdirs()
    val javaContent = buildString {
      appendLine("// AUTO-GENERATED BY GRADLE (generatePolymorphicShield) — DO NOT COMMIT")
      appendLine("package com.github.vortexvpn.service.sharing;")
      appendLine()
      appendLine("final class VortexPolymorphicGenerated {")
      appendLine("    static final long BUILD_TIMESTAMP_MS = ${buildTimestampMs}L;")
      appendLine("    static final int MBA_KEY_1 = ${formatJavaHex32(mbaKey1)};")
      appendLine("    static final int MBA_KEY_2 = ${formatJavaHex32(mbaKey2)};")
      appendLine("    static final int MBA_XOR_MASK = ${formatJavaHex32(mbaXorMask)};")
      appendLine("    static final int[] POLYMORPHIC_ARX_A = new int[] { ${arxA.joinToString(", ") { formatJavaHex32(it) }} };")
      appendLine("    static final int[] POLYMORPHIC_ARX_B = new int[] { ${arxB.joinToString(", ") { formatJavaHex32(it) }} };")
      appendLine("    static final byte[] BUILD_SECRET_DIGEST = new byte[] { ${buildSeedDigest.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] POLYMORPHIC_SBOX = new byte[] {")
      for (row in 0 until 16) {
        val slice = (0 until 16).map { col -> formatJavaByte(sbox[row * 16 + col]) }.joinToString(", ")
        appendLine("        $slice" + if (row < 15) "," else "")
      }
      appendLine("    };")
      appendLine("    static final byte[] POLYMORPHIC_INV_SBOX = new byte[] {")
      for (row in 0 until 16) {
        val slice = (0 until 16).map { col -> formatJavaByte(invSbox[row * 16 + col]) }.joinToString(", ")
        appendLine("        $slice" + if (row < 15) "," else "")
      }
      appendLine("    };")
      appendLine()
      appendLine("    static int mbaCombine(int x, int y, int roundIdx) {")
      appendLine("        int k1 = MBA_KEY_1 ^ (roundIdx * 0x9E3779B9);")
      appendLine("        int k2 = MBA_KEY_2 + (roundIdx * 0x85EBCA6B);")
      appendLine("        int xorXy = (x | y) - (x & y);")
      appendLine("        int sumXk1 = (xorXy ^ k1) + ((xorXy & k1) << 1);")
      appendLine("        return ((sumXk1 | k2) - (sumXk1 & ~k2)) ^ MBA_XOR_MASK;")
      appendLine("    }")
      appendLine("}")
    }
    javaGenFile.writeText(javaContent, Charsets.UTF_8)

    // Compile libvortex_shield.so for JVM unit tests and Android ABIs
    if (cppSourceFile.exists()) {
      try {
        val javaHome = System.getProperty("java.home") ?: System.getenv("JAVA_HOME") ?: ""
        val jniInclude = File(javaHome, "include")
        val jniLinuxInclude = File(jniInclude, "linux")
        val compiler = listOf("/usr/bin/g++", "/usr/bin/clang++").firstOrNull { File(it).canExecute() }
        if (compiler != null && jniInclude.isDirectory) {
          testJniDir.mkdirs()
          val outSo = File(testJniDir, "libvortex_shield.so")
          val proc = ProcessBuilder(
            compiler,
            "-shared",
            "-fPIC",
            "-O2",
            "-std=c++17",
            "-I${cppSourceFile.parentFile.absolutePath}",
            "-I${jniInclude.absolutePath}",
            "-I${jniLinuxInclude.absolutePath}",
            cppSourceFile.absolutePath,
            "-o",
            outSo.absolutePath
          ).redirectErrorStream(true).start()
          proc.waitFor()
        }
      } catch (_: Throwable) {
      }

      val candidates = mutableListOf<File>()
      System.getenv("NDK")?.takeIf { it.isNotBlank() }?.let { candidates.add(File(it)) }
      listOf("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME").forEach { envKey ->
        System.getenv(envKey)?.takeIf { it.isNotBlank() }?.let { ndkRoot ->
          candidates.add(File(ndkRoot, "toolchains/llvm/prebuilt/linux-x86_64"))
        }
      }
      val sdkRoot = System.getenv("ANDROID_SDK_ROOT")?.takeIf { it.isNotBlank() }
        ?: System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }
        ?: "/opt/android/sdk"
      candidates.add(File(sdkRoot, "ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64"))
      val ndkParent = File(sdkRoot, "ndk")
      if (ndkParent.isDirectory) {
        ndkParent.listFiles()
          ?.filter { it.isDirectory }
          ?.sortedByDescending { it.name }
          ?.forEach { dir ->
            candidates.add(File(dir, "toolchains/llvm/prebuilt/linux-x86_64"))
          }
      }
      val ndkToolchain = candidates.firstOrNull { File(it, "bin/aarch64-linux-android21-clang").canExecute() }
        ?: throw GradleException(
          "Android NDK LLVM toolchain not found. Install NDK 27.0.12077973 or set NDK=/path/to/ndk/toolchains/llvm/prebuilt/linux-x86_64."
        )
      val androidAbis = listOf(
        "arm64-v8a" to "aarch64-linux-android21-clang++",
        "x86_64" to "x86_64-linux-android21-clang++",
        "armeabi-v7a" to "armv7a-linux-androideabi21-clang++"
      )
      for ((abiName, cxxCompilerName) in androidAbis) {
        val cxxBin = File(ndkToolchain, "bin/$cxxCompilerName")
        if (!cxxBin.canExecute()) {
          throw GradleException("Missing NDK C++ compiler for vortex_shield ($abiName): ${cxxBin.absolutePath}")
        }
        val abiOutDir = File(outputRoot, abiName)
        abiOutDir.mkdirs()
        val outShieldSo = File(abiOutDir, "libvortex_shield.so")
        val shieldProc = ProcessBuilder(
          cxxBin.absolutePath,
          "-shared",
          "-fPIC",
          "-O2",
          "-std=c++17",
          "-fvisibility=hidden",
          "-Wl,-z,max-page-size=16384",
          "-I${cppSourceFile.parentFile.absolutePath}",
          cppSourceFile.absolutePath,
          "-o",
          outShieldSo.absolutePath
        ).redirectErrorStream(true).start()
        val shieldOut = shieldProc.inputStream.bufferedReader().readText()
        val shieldExit = shieldProc.waitFor()
        if (shieldExit != 0 || !outShieldSo.isFile) {
          throw GradleException("Failed to build libvortex_shield.so for $abiName:\n$shieldOut")
        }
      }
    }
  }
}

tasks.matching { it.name == "preBuild" }.configureEach {
  dependsOn(buildVortexCore)
  dependsOn(generatePolymorphicShield)
}

tasks.matching { it.name == "validateSigningRelease" }.configureEach {
  val fallbackKeystore = defaultReleaseKeystoreFile
  doFirst {
    val keystorePath = System.getenv("KEYSTORE_PATH")
    val storePass = System.getenv("STORE_PASSWORD")
    val keyPass = System.getenv("KEY_PASSWORD")
    val keystoreFile = if (!keystorePath.isNullOrBlank()) File(keystorePath) else fallbackKeystore
    if (!keystoreFile.exists() || !keystoreFile.isFile || keystoreFile.length() == 0L) {
      throw GradleException("Release signing failed closed: permanent release keystore file not found or empty at KEYSTORE_PATH.")
    }
    if (storePass.isNullOrBlank() || keyPass.isNullOrBlank()) {
      throw GradleException("Release signing failed closed: STORE_PASSWORD and KEY_PASSWORD environment variables are required for release builds.")
    }
  }
}
