import com.google.gms.googleservices.GoogleServicesPlugin.MissingGoogleServicesStrategy
import java.io.File
import java.net.URI
import java.security.MessageDigest
import java.util.zip.ZipFile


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
  packaging {
    jniLibs {
      keepDebugSymbols.add("**/*.so")
      excludes.add("**/libxivpn.so")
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

val arm64SoFile = layout.projectDirectory.file("src/main/jniLibs/arm64-v8a/libxivpn.so").asFile
val x86SoFile = layout.projectDirectory.file("src/main/jniLibs/x86_64/libxivpn.so").asFile
val arm64VortexCoreFile = layout.projectDirectory.file("src/main/jniLibs/arm64-v8a/libvortexcore.so").asFile
val x86VortexCoreFile = layout.projectDirectory.file("src/main/jniLibs/x86_64/libvortexcore.so").asFile
val defaultReleaseKeystoreFile = file("${rootDir}/my-upload-key.jks")

val ensureNativeLibs by tasks.registering {
  val arm64So = arm64SoFile
  val x86So = x86SoFile
  val arm64Core = arm64VortexCoreFile
  val x86Core = x86VortexCoreFile
  doLast {
    val expectedBaseArm64Sha256 = "21c1ff02f2252408c0435a3b09beeb95fb3229d96f1d36455fb603919cbc85a8"
    val expectedBaseX86Sha256 = "53f96a1aed7db5421399ba45a16f9183c92589c5247cfb3ba450f7f14605e74d"
    val expectedVortexCoreArm64Sha256 = "fde1ccc5d82d1c319496999093cbe989af99204cade0e9334e95de24e6a17531"
    val expectedVortexCoreX86Sha256 = "60e6e0ae0bbf8df847cf7f6fc196386342ac507fb4048dd4aaeafdf9e008f963"

    val sha256Hex = { target: File ->
      val digest = MessageDigest.getInstance("SHA-256")
      target.inputStream().use { input ->
        val buffer = ByteArray(8192)
        var read = input.read(buffer)
        while (read != -1) {
          digest.update(buffer, 0, read)
          read = input.read(buffer)
        }
      }
      digest.digest().joinToString("") { "%02x".format(it) }
    }

    val hexToBytes = { hex: String ->
      ByteArray(hex.length / 2) { idx ->
        hex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
      }
    }

    val sanitizeToVortexCore = { src: File, dst: File, isArm64: Boolean ->
      val raw = src.readBytes()
      val needle = "libxivpn".toByteArray(Charsets.US_ASCII)
      val replacement = "vtx_core".toByteArray(Charsets.US_ASCII)
      var i = 0
      while (i <= raw.size - needle.size) {
        var match = true
        for (j in needle.indices) {
          if (raw[i + j] != needle[j]) {
            match = false
            break
          }
        }
        if (match) {
          for (j in replacement.indices) {
            raw[i + j] = replacement[j]
          }
          i += needle.size
        } else {
          i++
        }
      }
      // Patch (*TLSConfig).Build, (*Config).GetTLSConfig, and (*RandCarrier).verifyPeerCert
      // so pcs/vcn migration and bug-host SNI work seamlessly without Root CA mismatch errors
      if (isArm64) {
        val off1 = 0x1bf4588 - 0x4000
        val patch1 = hexToBytes("1f2003d5")
        System.arraycopy(patch1, 0, raw, off1, patch1.size)
        val off2 = 0x15f7c84 - 0x4000
        val patch2 = hexToBytes("e20340b222800239026440f9420000b4")
        System.arraycopy(patch2, 0, raw, off2, patch2.size)
        val off3 = 0x15f73b8 - 0x4000
        val patch3 = hexToBytes("1f2003d5")
        System.arraycopy(patch3, 0, raw, off3, patch3.size)
      } else {
        val off1 = 0x1df1339 - 0x4000
        val patch1 = hexToBytes("909090909090")
        System.arraycopy(patch1, 0, raw, off1, patch1.size)
        val off2 = 0x1731598 - 0x4000
        val patch2 = hexToBytes("c681a0000000014883b8c8000000007402eb25")
        System.arraycopy(patch2, 0, raw, off2, patch2.size)
        val off3 = 0x1730a41 - 0x4000
        val patch3 = hexToBytes("909090909090")
        System.arraycopy(patch3, 0, raw, off3, patch3.size)
      }
      dst.parentFile.mkdirs()
      dst.writeBytes(raw)
      dst.setExecutable(true, false)
    }

    val arm64CoreValid = arm64Core.exists() && sha256Hex(arm64Core) == expectedVortexCoreArm64Sha256
    val x86CoreValid = x86Core.exists() && sha256Hex(x86Core) == expectedVortexCoreX86Sha256

    if (!arm64CoreValid || !x86CoreValid) {
      val arm64BaseValid = arm64So.exists() && sha256Hex(arm64So) == expectedBaseArm64Sha256
      val x86BaseValid = x86So.exists() && sha256Hex(x86So) == expectedBaseArm64Sha256 || (x86So.exists() && sha256Hex(x86So) == expectedBaseX86Sha256)

      if (!arm64BaseValid || !x86BaseValid) {
        arm64So.parentFile.mkdirs()
        x86So.parentFile.mkdirs()
        val tmpApk = File(System.getProperty("java.io.tmpdir"), "vortex-base-core.apk")
        URI("https://github.com/Exclude0122/xivpn/releases/download/v1.11.1/xivpn-universal.apk").toURL().openStream().use { input ->
          tmpApk.outputStream().use { output -> input.copyTo(output) }
        }
        ZipFile(tmpApk).use { zip ->
          zip.getEntry("lib/arm64-v8a/libxivpn.so")?.let { entry ->
            zip.getInputStream(entry).use { input ->
              arm64So.outputStream().use { output -> input.copyTo(output) }
            }
            arm64So.setExecutable(true, false)
          }
          zip.getEntry("lib/x86_64/libxivpn.so")?.let { entry ->
            zip.getInputStream(entry).use { input ->
              x86So.outputStream().use { output -> input.copyTo(output) }
            }
            x86So.setExecutable(true, false)
          }
        }
        tmpApk.delete()
      }

      if (arm64So.exists()) {
        sanitizeToVortexCore(arm64So, arm64Core, true)
      }
      if (x86So.exists()) {
        sanitizeToVortexCore(x86So, x86Core, false)
      }
    }

    val actualArm64CoreSha = if (arm64Core.exists()) sha256Hex(arm64Core) else "missing"
    val actualX86CoreSha = if (x86Core.exists()) sha256Hex(x86Core) else "missing"
    if (actualArm64CoreSha != expectedVortexCoreArm64Sha256) {
      throw GradleException("SHA-256 verification failed for arm64-v8a/libvortexcore.so: expected $expectedVortexCoreArm64Sha256, got $actualArm64CoreSha")
    }
    if (actualX86CoreSha != expectedVortexCoreX86Sha256) {
      throw GradleException("SHA-256 verification failed for x86_64/libvortexcore.so: expected $expectedVortexCoreX86Sha256, got $actualX86CoreSha")
    }
  }
}

val generatePolymorphicShield by tasks.registering {
  val cppHeaderFile = layout.projectDirectory.file("src/main/cpp/vortex_generated_polymorphic.h").asFile
  val javaGenFile = layout.projectDirectory.file("src/main/java/com/github/vortexvpn/service/sharing/VortexPolymorphicGenerated.java").asFile
  val cppSourceFile = layout.projectDirectory.file("src/main/cpp/vortex_shield_jni.cpp").asFile
  val testJniDir = layout.projectDirectory.dir("src/test/jniLibs").asFile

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

    // If a host C++ compiler (g++ or clang++) and JNI headers exist, compile libvortex_shield.so for JVM unit tests!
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
    }
  }
}

tasks.matching { it.name == "preBuild" }.configureEach {
  dependsOn(ensureNativeLibs)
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
