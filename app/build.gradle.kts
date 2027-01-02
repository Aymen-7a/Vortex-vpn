import com.android.build.api.artifact.SingleArtifact
import vortex.verification.ReleasePackage
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest

val vortexCoreOutputDir = layout.buildDirectory.dir("generated/jniLibs")
val protectedOutputDir = layout.buildDirectory.dir("generated/vortex").get().asFile

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
  alias(libs.plugins.google.devtools.ksp)
}

// Keep Android's integer upgrade order separate from the version people see.
// The original build-1 used code 1. 1.1 -> 10001, 1.2 -> 10002, 2 -> 20000.
val vortexVersion = providers.environmentVariable("VORTEX_VERSION_NAME")
  .orElse(providers.gradleProperty("vortexVersion")).get()
require(vortexVersion.matches(Regex("""[1-9][0-9]{0,5}(?:\.[1-9][0-9]{0,3})?"""))) {
  "Expected a stable version N or a test version N.M (M = 1..9999)"
}
val vortexMajor = vortexVersion.substringBefore('.').toLong()
val vortexMinor = vortexVersion.substringAfter('.', "0").toInt()
val vortexCode = if (vortexVersion == "1") 1L else vortexMajor * 10_000 + vortexMinor
require(vortexCode in 1L..2_100_000_000L) { "Android versionCode limit exceeded" }
providers.environmentVariable("VORTEX_VERSION_CODE").orNull?.let { expected ->
  require(expected == vortexCode.toString()) { "Version does not match the reviewed Android versionCode" }
}

// Android verifies the installed APK. Pin the public certificate of this
// build's own signing key so a separate publisher gets a separate identity.
fun signingCertificateSha256(file: File, alias: String, password: String?): String {
  // Sync and host-only tests do not need a keystore. An installable build
  // without a pin is rejected by validateSigning and by the protected APIs.
  if (!file.isFile || password.isNullOrEmpty()) return ""
  val chars = password.toCharArray()
  try {
    val store = KeyStore.getInstance(file, chars)
    require(store.isKeyEntry(alias)) { "No signing key for the configured alias" }
    val certificate = requireNotNull(store.getCertificate(alias))
    return MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
      .joinToString("") { "%02x".format(it.toInt() and 0xff) }
  } catch (e: Exception) {
    throw GradleException("Cannot read the public signing certificate. Check the keystore, alias and store password.")
  } finally {
    chars.fill('\u0000')
  }
}

// Do not pass signing credentials to compiler scripts, downloaders or tests.
val privateBuildVariables = setOf(
  "GITHUB_TOKEN", "GH_TOKEN", "KEYSTORE_PATH", "KEY_PASSWORD", "STORE_PASSWORD",
  "VORTEX_KEYSTORE_BASE64", "VORTEX_STORE_PASSWORD", "VORTEX_KEY_PASSWORD",
  "VORTEX_LOCAL_DEBUG_PASSWORD", "SIGNING_KEY_BASE64"
)

fun ProcessBuilder.withoutBuildCredentials() = apply {
  environment().keys.removeAll(privateBuildVariables + "VORTEX_BUILD_SECRET_HEX")
}

val releaseStore = System.getenv("KEYSTORE_PATH")?.takeIf { it.isNotBlank() }?.let { file(it) }
  ?: rootProject.file("my-upload-key.jks")
val releaseStorePassword = System.getenv("STORE_PASSWORD") ?: System.getenv("VORTEX_STORE_PASSWORD")
val releaseKeyPassword = System.getenv("KEY_PASSWORD") ?: System.getenv("VORTEX_KEY_PASSWORD")
val debugStore = rootProject.file("debug.keystore")
val debugPassword = System.getenv("VORTEX_LOCAL_DEBUG_PASSWORD") ?: "android"
val releaseSigner by lazy { signingCertificateSha256(releaseStore, "upload", releaseStorePassword) }
val debugSigner by lazy { signingCertificateSha256(debugStore, "androiddebugkey", debugPassword) }

// Read on demand. A release must never consume a local fallback on CI.
fun configuredBuildSecret(): String? {
  val name = "VORTEX_BUILD_SECRET_HEX"
  if (System.getenv("VORTEX_FORCE_MISSING_SECRET_TEST") == "1") return null
  System.getenv(name)?.trim()?.takeIf(String::isNotEmpty)?.let { return it }
  if (System.getenv("CI").equals("true", ignoreCase = true)) return null
  providers.gradleProperty(name).orNull?.trim()?.takeIf(String::isNotEmpty)?.let { return it }
  for (candidate in listOf(rootProject.file(".env"), rootProject.file("local.properties"))) {
    if (!candidate.isFile) continue
    for (line in candidate.readLines(Charsets.UTF_8)) {
      if (!line.trim().startsWith("$name=")) continue
      val value = line.substringAfter('=').trim().removeSurrounding("\"").removeSurrounding("'")
      if (value.isNotEmpty()) return value
    }
  }
  return null
}

val verifyMinifiedRelease = providers.gradleProperty("vortexVerifyRelease").orNull == "true"

android {
  namespace = "com.github.vortexvpn"
  ndkVersion = "27.0.12077973"
  compileSdk { version = release(36) { minorApiLevel = 1 } }

  if (verifyMinifiedRelease) testBuildType = "release"

  defaultConfig {
    applicationId = "com.github.vortexvpn"
    minSdk = 28
    targetSdk = 36
    versionCode = vortexCode.toInt()
    versionName = vortexVersion
    buildConfigField("String", "VERSION_LABEL", "\"$vortexVersion\"")

    testInstrumentationRunner = if (verifyMinifiedRelease) {
      "com.github.vortexvpn.verify.ReleaseSharingSmoke"
    } else "androidx.test.runner.AndroidJUnitRunner"
  }

  signingConfigs {
    create("release") {
      storeFile = releaseStore
      storePassword = releaseStorePassword
      keyAlias = "upload"
      keyPassword = releaseKeyPassword
    }
    create("debugConfig") {
      storeFile = debugStore
      storePassword = debugPassword
      keyAlias = "androiddebugkey"
      keyPassword = debugPassword
    }
  }

  buildTypes {
    release {
      isCrunchPngs = false
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      buildConfigField("String", "PROTECTED_SIGNER_SHA256", "\"$releaseSigner\"")
      signingConfig = signingConfigs.getByName("release")
    }
    debug {
      // Debug builds are a separate Android application. An ephemeral debug key must
      // NEVER collide with the installable, permanently signed com.github.vortexvpn.
      applicationIdSuffix = ".debug"
      versionNameSuffix = "-debug"
      buildConfigField("String", "PROTECTED_SIGNER_SHA256", "\"$debugSigner\"")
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
    // Test the production UI through Android APIs. Do not retain internal APIs for tests.
    if (verifyMinifiedRelease) getByName("androidTest").setRoot("src/releaseTest")
    // The host-side package checker is shared only with JVM tests.
    getByName("test").java.directories.add(rootProject.file("buildSrc/src/main/java").path)
    // Requires the host loopback peers built by native/core/test.sh.
    if (providers.gradleProperty("vortexInterop").orNull == "true") {
      getByName("test").java.directories.add("src/interop/java")
    }
    getByName("main") {
      java.directories.add(File(protectedOutputDir, "java").path)
      jniLibs.directories.add(vortexCoreOutputDir.get().asFile.path)
    }
  }
  packaging {
    jniLibs {
      useLegacyPackaging = true
    }
  }
  testOptions {
    unitTests {
      isIncludeAndroidResources = true
      // Robolectric downloads the Android platform jar lazily during test runtime.
      // Pin the resolver to Maven Central so local and CI runs use the same source.
      all {
        it.environment.keys.removeAll(privateBuildVariables)
        it.systemProperty("robolectric.dependency.repo.url", "https://repo.maven.apache.org/maven2")
        val material = configuredBuildSecret()
        if (material != null) it.environment("VORTEX_BUILD_SECRET_HEX", material)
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
  implementation(libs.androidx.security.crypto)
  implementation(libs.androidx.sqlite.ktx)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  implementation(libs.okhttp)
  implementation("net.zetetic:sqlcipher-android:4.6.1@aar")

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
  if (!verifyMinifiedRelease) {
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.runner)
  }
  debugImplementation(libs.androidx.compose.ui.test.manifest)
  debugImplementation(libs.androidx.compose.ui.tooling)
  "ksp"(libs.androidx.room.compiler)
}

val nativeVortexCoreSrcDir = rootProject.file("native/core")
val generatedJniLibsDirFile = vortexCoreOutputDir.get().asFile

val generatePolymorphicShield by tasks.registering {
  val cppHeaderFile = File(protectedOutputDir, "cpp/vortex_generated_polymorphic.h")
  val javaGenFile = File(protectedOutputDir, "java/com/github/vortexvpn/service/sharing/VortexPolymorphicGenerated.java")
  val cppSourceFile = layout.projectDirectory.file("src/main/cpp/vortex_shield_jni.cpp").asFile
  val testJniDir = File(protectedOutputDir, "host")
  doLast {
    // Old builds left generated sources under src/main. Never compile two
    // versions of the same Java class, or include a header from an old build.
    val marker = "// AUTO-GENERATED BY GRADLE (generatePolymorphicShield) — DO NOT COMMIT"
    for (old in listOf(
        file("src/main/java/com/github/vortexvpn/service/sharing/VortexPolymorphicGenerated.java"),
        file("src/main/cpp/vortex_generated_polymorphic.h"))) {
      if (old.exists()) {
        val generated = old.isFile && old.bufferedReader().use { it.readLine() } == marker
        if (!generated || !old.delete()) {
          throw GradleException("Move the obsolete generated file before building: ${old.name}")
        }
      }
    }
    val rawSecret = configuredBuildSecret()
    if (rawSecret == null) {
      throw GradleException(
        "VORTEX_BUILD_SECRET_HEX is missing. Build aborted: provide a valid hexadecimal secret (64 to 256 hex characters)."
      )
    }
    val trimmedSecret = rawSecret.trim()
    if (trimmedSecret.isEmpty()) {
      throw GradleException(
        "VORTEX_BUILD_SECRET_HEX is empty after trimming whitespace."
      )
    }
    if (trimmedSecret.startsWith("0x") || trimmedSecret.startsWith("0X")) {
      throw GradleException(
        "VORTEX_BUILD_SECRET_HEX must not start with a 0x prefix; provide raw hexadecimal digits only."
      )
    }
    if ((trimmedSecret.length and 1) != 0) {
      throw GradleException(
        "VORTEX_BUILD_SECRET_HEX has an odd number of characters; hexadecimal secrets must have even length."
      )
    }
    for (i in trimmedSecret.indices) {
      val c = trimmedSecret[i]
      val isHex = (c in '0'..'9') || (c in 'a'..'f') || (c in 'A'..'F')
      if (!isHex) {
        throw GradleException(
          "VORTEX_BUILD_SECRET_HEX contains non-hexadecimal characters."
        )
      }
    }
    if (trimmedSecret.length < 64 || trimmedSecret.length > 256) {
      throw GradleException(
        "VORTEX_BUILD_SECRET_HEX length is outside the required range of 64 to 256 hex characters (32 to 128 bytes)."
      )
    }

    val byteLen = trimmedSecret.length / 2
    val ikm = ByteArray(byteLen)
    val seenBytes = BooleanArray(256)
    var distinctCount = 0
    for (i in 0 until byteLen) {
      val hi = Character.digit(trimmedSecret[i * 2], 16)
      val lo = Character.digit(trimmedSecret[i * 2 + 1], 16)
      val bVal = ((hi shl 4) or lo) and 0xFF
      ikm[i] = bVal.toByte()
      if (!seenBytes[bVal]) {
        seenBytes[bVal] = true
        distinctCount++
      }
    }
    if (distinctCount < 4) {
      ikm.fill(0)
      throw GradleException(
        "VORTEX_BUILD_SECRET_HEX rejected: trivial or low-entropy repeating byte pattern."
      )
    }

    println("VORTEX_BUILD_SECRET_HEX detected; deterministic build material generation enabled.")

    val buildTimestampMs = System.getenv("VORTEX_BUILD_TIMESTAMP_MS")?.trim()?.toLongOrNull()
      ?: 1761955200000L // Baseline 2025-11-01T00:00:00Z floor

    val hmacSha256 = { key: ByteArray, dataChunks: Array<ByteArray> ->
      var k = key
      var tk: ByteArray? = null
      if (k.size > 64) {
        tk = MessageDigest.getInstance("SHA-256").digest(k)
        k = tk
      }
      val ipad = ByteArray(64) { 0x36.toByte() }
      val opad = ByteArray(64) { 0x5C.toByte() }
      for (i in k.indices) {
        ipad[i] = (ipad[i].toInt() xor k[i].toInt()).toByte()
        opad[i] = (opad[i].toInt() xor k[i].toInt()).toByte()
      }
      val innerMd = MessageDigest.getInstance("SHA-256")
      innerMd.update(ipad)
      for (chunk in dataChunks) {
        innerMd.update(chunk)
      }
      val innerHash = innerMd.digest()
      val outerMd = MessageDigest.getInstance("SHA-256")
      outerMd.update(opad)
      outerMd.update(innerHash)
      val out = outerMd.digest()
      ipad.fill(0)
      opad.fill(0)
      innerHash.fill(0)
      tk?.fill(0)
      out
    }

    val hkdfExpandDomain = { prk: ByteArray, domainLabel: String, context: String, outLen: Int ->
      val infoBytes = "VORTEX-HKDF-V4|$domainLabel|$context|len=$outLen".toByteArray(Charsets.UTF_8)
      val result = ByteArray(outLen)
      var prev = ByteArray(0)
      var offset = 0
      var counter = 1
      val ctrByte = ByteArray(1)
      try {
        while (offset < outLen) {
          ctrByte[0] = counter.toByte()
          counter++
          val next = hmacSha256(prk, arrayOf(prev, infoBytes, ctrByte))
          prev.fill(0)
          prev = next
          val toCopy = minOf(prev.size, outLen - offset)
          System.arraycopy(prev, 0, result, offset, toCopy)
          offset += toCopy
        }
        result
      } finally {
        prev.fill(0)
        infoBytes.fill(0)
      }
    }

    val readUint32BE = { b: ByteArray, off: Int ->
      ((b[off].toInt() and 0xFF) shl 24) or
        ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or
        (b[off + 3].toInt() and 0xFF)
    }

    val hkdfSalt = "VORTEX-SHIELD-HKDF-SALT-V4".toByteArray(Charsets.UTF_8)
    val prk = hmacSha256(hkdfSalt, arrayOf(ikm))
    ikm.fill(0)
    hkdfSalt.fill(0)

    val buildMarker16: ByteArray
    val sboxStream512: ByteArray
    val arxBlockA: ByteArray
    val arxBlockB: ByteArray
    val mbaBlock: ByteArray
    val innerStreamKey32: ByteArray
    val outerAeadKey32: ByteArray
    val apkBindingKey32: ByteArray
    val fileContextKey32: ByteArray
    val configContextKey32: ByteArray
    try {
      buildMarker16 = hkdfExpandDomain(prk, "VORTEX/V4/BUILD-MARKER", "public-build-marker", 16)
      sboxStream512 = hkdfExpandDomain(prk, "VORTEX/V4/POLYMORPHIC-SBOX", "sbox-bijection-stream", 512)
      arxBlockA = hkdfExpandDomain(prk, "VORTEX/V4/ARX-TABLE-A", "arx-words-a", 32)
      arxBlockB = hkdfExpandDomain(prk, "VORTEX/V4/ARX-TABLE-B", "arx-words-b", 32)
      mbaBlock = hkdfExpandDomain(prk, "VORTEX/V4/MBA-CONSTANTS", "mba-odd-multipliers", 32)
      innerStreamKey32 = hkdfExpandDomain(prk, "VORTEX/V4/INNER-STREAM", "inner-stream-key", 32)
      outerAeadKey32 = hkdfExpandDomain(prk, "VORTEX/V4/OUTER-AEAD", "outer-aead-key", 32)
      apkBindingKey32 = hkdfExpandDomain(prk, "VORTEX/V4/APK-BINDING", "apk-signature-binding", 32)
      fileContextKey32 = hkdfExpandDomain(prk, "VORTEX/V4/FILE-CONTEXT", "vtx-file-envelope", 32)
      configContextKey32 = hkdfExpandDomain(prk, "VORTEX/V4/CONFIG-CONTEXT", "config-link-vault", 32)
    } finally {
      prk.fill(0)
    }

    val arxA = IntArray(8) { i -> readUint32BE(arxBlockA, i * 4) }
    val arxB = IntArray(8) { i -> readUint32BE(arxBlockB, i * 4) }
    val mbaOdd = IntArray(8) { i -> readUint32BE(mbaBlock, i * 4) or 1 }
    val mbaKey1 = mbaOdd[0]
    val mbaKey2 = mbaOdd[1]
    val mbaXorMask = mbaOdd[2] or 1
    val buildSeedDigest = apkBindingKey32

    // Generate deterministic nonlinear 256-byte S-Box bijection from DOMAIN_POLYMORPHIC_SBOX
    val sbox = IntArray(256) { it }
    var step = 0
    for (i in 255 downTo 1) {
      val b0 = sboxStream512[step * 2].toInt() and 0xFF
      val b1 = sboxStream512[step * 2 + 1].toInt() and 0xFF
      val randVal = (b0 shl 8) or b1
      val j = randVal % (i + 1)
      val tmp = sbox[i]
      sbox[i] = sbox[j]
      sbox[j] = tmp
      step++
    }
    sboxStream512.fill(0)
    if (sbox[0] == 0) {
      val tmp = sbox[0]
      sbox[0] = sbox[1]
      sbox[1] = tmp
    }
    val invSbox = IntArray(256)
    for (i in 0..255) {
      invSbox[sbox[i]] = i
    }

    val mbaCompute = { x: Int, y: Int, roundIdx: Int ->
      val k1 = mbaKey1 xor (roundIdx * -0x61c88647) // 0x9E3779B9
      val k2 = mbaKey2 + (roundIdx * -0x7a143595)   // 0x85EBCA6B
      val xorXy = (x or y) - (x and y)
      val sumXk1 = (xorXy xor k1) + ((xorXy and k1) shl 1)
      ((sumXk1 or k2) - (sumXk1 and k2.inv())) xor mbaXorMask
    }

    val maskDomainKey32 = { rawKey32: ByteArray, domainTag: Int ->
      val masked = ByteArray(32)
      for (i in 0 until 32) {
        val w = i ushr 2
        val laneShift = (3 - (i and 3)) shl 3
        val a = arxA[w] xor (domainTag * 0x045D9F3B)
        val b = arxB[7 - w] + (domainTag * 0x119DE1F3)
        val mba = mbaCompute(a, b, w xor (domainTag shl 4))
        val mixedWord = Integer.rotateLeft(a xor mba, (w * 5) + 3) +
          Integer.rotateRight(b xor mba, (w * 3) + 1)
        val preMask = (mixedWord ushr laneShift) and 0xFF
        val postMask = (mba ushr laneShift) and 0xFF
        val rot = ((i + domainTag) % 7) + 1

        val x0 = (rawKey32[i].toInt() and 0xFF) xor preMask
        val s = sbox[x0] and 0xFF
        val r = ((s shl rot) or (s ushr (8 - rot))) and 0xFF
        masked[i] = (r xor postMask).toByte()
      }
      masked
    }

    val maskedBuildSecretDigest32 = maskDomainKey32(buildSeedDigest, 1)
    val maskedInnerStreamKey32 = maskDomainKey32(innerStreamKey32, 2)
    val maskedOuterAeadKey32 = maskDomainKey32(outerAeadKey32, 3)
    val maskedApkBindingKey32 = maskDomainKey32(apkBindingKey32, 4)
    val maskedFileContextKey32 = maskDomainKey32(fileContextKey32, 5)
    val maskedConfigContextKey32 = maskDomainKey32(configContextKey32, 6)

    // Immediately wipe raw unmasked domain keys so they never touch disk
    innerStreamKey32.fill(0)
    outerAeadKey32.fill(0)
    apkBindingKey32.fill(0)
    fileContextKey32.fill(0)
    configContextKey32.fill(0)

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
      appendLine("#define VORTEX_TAG_BUILD_SECRET_DIGEST (1u)")
      appendLine("#define VORTEX_TAG_INNER_STREAM_KEY (2u)")
      appendLine("#define VORTEX_TAG_OUTER_AEAD_KEY (3u)")
      appendLine("#define VORTEX_TAG_APK_BINDING_KEY (4u)")
      appendLine("#define VORTEX_TAG_FILE_CONTEXT_KEY (5u)")
      appendLine("#define VORTEX_TAG_CONFIG_CONTEXT_KEY (6u)")
      appendLine()
      appendLine("static const uint32_t VORTEX_POLYMORPHIC_MBA_CONSTANTS[8] = {")
      appendLine("    " + mbaOdd.joinToString(", ") { formatHexU32(it) })
      appendLine("};")
      appendLine()
      appendLine("static const uint32_t VORTEX_POLYMORPHIC_ARX_A[8] = {")
      appendLine("    " + arxA.joinToString(", ") { formatHexU32(it) })
      appendLine("};")
      appendLine()
      appendLine("static const uint32_t VORTEX_POLYMORPHIC_ARX_B[8] = {")
      appendLine("    " + arxB.joinToString(", ") { formatHexU32(it) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_BUILD_MARKER[16] = {")
      appendLine("    " + buildMarker16.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("// White-Box Masked Domain Key Tables (raw keys are never stored in .rodata)")
      appendLine("static const uint8_t VORTEX_MASKED_BUILD_SECRET_DIGEST[32] = {")
      appendLine("    " + maskedBuildSecretDigest32.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_MASKED_DOMAIN_INNER_STREAM_KEY[32] = {")
      appendLine("    " + maskedInnerStreamKey32.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_MASKED_DOMAIN_OUTER_AEAD_KEY[32] = {")
      appendLine("    " + maskedOuterAeadKey32.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_MASKED_DOMAIN_APK_BINDING_KEY[32] = {")
      appendLine("    " + maskedApkBindingKey32.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_MASKED_DOMAIN_FILE_CONTEXT_KEY[32] = {")
      appendLine("    " + maskedFileContextKey32.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
      appendLine("};")
      appendLine()
      appendLine("static const uint8_t VORTEX_MASKED_DOMAIN_CONFIG_CONTEXT_KEY[32] = {")
      appendLine("    " + maskedConfigContextKey32.joinToString(", ") { formatHexU8(it.toInt() and 0xFF) })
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
      appendLine("// Branchless 32-bit bijection fixing 0: maps syndrome == 0 -> 0, and any syndrome != 0 -> non-zero avalanche")
      appendLine("static inline uint32_t vortex_branchless_poison_mix32(uint32_t syndrome, uint32_t word_idx, uint32_t domain_tag) {")
      appendLine("    uint32_t odd_factor = ((((word_idx & 7u) << 1u) + 1u) ^ ((domain_tag & 0xFFu) << 4u)) | 1u;")
      appendLine("    uint32_t h = syndrome * odd_factor;")
      appendLine("    h ^= (h >> 16);")
      appendLine("    h *= 0x85EBCA6Bu;")
      appendLine("    h ^= (h >> 13);")
      appendLine("    h *= 0xC2B2AE35u;")
      appendLine("    h ^= (h >> 16);")
      appendLine("    return h;")
      appendLine("}")
      appendLine()
      appendLine("static inline void vortex_unmask_domain_key_32(const uint8_t masked_key[32], uint32_t domain_tag, uint32_t integrity_syndrome, uint8_t out_key[32]) {")
      appendLine("    for (uint32_t i = 0u; i < 32u; ++i) {")
      appendLine("        uint32_t w = i >> 2u;")
      appendLine("        uint32_t lane_shift = (3u - (i & 3u)) << 3u;")
      appendLine("        uint32_t poison = vortex_branchless_poison_mix32(integrity_syndrome, w, domain_tag);")
      appendLine("        uint32_t poison_rot = (poison << 13u) | (poison >> 19u);")
      appendLine("        uint32_t a = (VORTEX_POLYMORPHIC_ARX_A[w] ^ (domain_tag * 0x045D9F3Bu)) ^ poison;")
      appendLine("        uint32_t b = (VORTEX_POLYMORPHIC_ARX_B[7u - w] + (domain_tag * 0x119DE1F3u)) ^ poison_rot;")
      appendLine("        uint32_t mba = vortex_mba_combine(a, b, w ^ (domain_tag << 4u));")
      appendLine("        uint32_t rot_a = ((a ^ mba) << ((w * 5u) + 3u)) | ((a ^ mba) >> (32u - ((w * 5u) + 3u)));")
      appendLine("        uint32_t rot_b = ((b ^ mba) >> ((w * 3u) + 1u)) | ((b ^ mba) << (32u - ((w * 3u) + 1u)));")
      appendLine("        uint32_t mixed_word = rot_a + rot_b;")
      appendLine("        uint8_t pre_mask = static_cast<uint8_t>((mixed_word >> lane_shift) & 0xFFu);")
      appendLine("        uint8_t post_mask = static_cast<uint8_t>((mba >> lane_shift) & 0xFFu);")
      appendLine("        uint32_t rot = ((i + domain_tag) % 7u) + 1u;")
      appendLine("        uint8_t r = masked_key[i] ^ post_mask;")
      appendLine("        uint8_t s = static_cast<uint8_t>(((r >> rot) | (r << (8u - rot))) & 0xFFu);")
      appendLine("        uint8_t x0 = VORTEX_POLYMORPHIC_INV_SBOX[s];")
      appendLine("        out_key[i] = x0 ^ pre_mask;")
      appendLine("    }")
      appendLine("}")
      appendLine()
      appendLine("#endif // VORTEX_GENERATED_POLYMORPHIC_H")
    }
    if (!cppHeaderFile.isFile || cppHeaderFile.readText(Charsets.UTF_8) != headerContent) {
      cppHeaderFile.writeText(headerContent, Charsets.UTF_8)
    }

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
      appendLine("    static final int TAG_BUILD_SECRET_DIGEST = 1;")
      appendLine("    static final int TAG_INNER_STREAM_KEY = 2;")
      appendLine("    static final int TAG_OUTER_AEAD_KEY = 3;")
      appendLine("    static final int TAG_APK_BINDING_KEY = 4;")
      appendLine("    static final int TAG_FILE_CONTEXT_KEY = 5;")
      appendLine("    static final int TAG_CONFIG_CONTEXT_KEY = 6;")
      appendLine("    static final int[] POLYMORPHIC_MBA_CONSTANTS = new int[] { ${mbaOdd.joinToString(", ") { formatJavaHex32(it) }} };")
      appendLine("    static final int[] POLYMORPHIC_ARX_A = new int[] { ${arxA.joinToString(", ") { formatJavaHex32(it) }} };")
      appendLine("    static final int[] POLYMORPHIC_ARX_B = new int[] { ${arxB.joinToString(", ") { formatJavaHex32(it) }} };")
      appendLine("    static final byte[] BUILD_MARKER = new byte[] { ${buildMarker16.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] MASKED_BUILD_SECRET_DIGEST = new byte[] { ${maskedBuildSecretDigest32.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] MASKED_DOMAIN_INNER_STREAM_KEY = new byte[] { ${maskedInnerStreamKey32.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] MASKED_DOMAIN_OUTER_AEAD_KEY = new byte[] { ${maskedOuterAeadKey32.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] MASKED_DOMAIN_APK_BINDING_KEY = new byte[] { ${maskedApkBindingKey32.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] MASKED_DOMAIN_FILE_CONTEXT_KEY = new byte[] { ${maskedFileContextKey32.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
      appendLine("    static final byte[] MASKED_DOMAIN_CONFIG_CONTEXT_KEY = new byte[] { ${maskedConfigContextKey32.joinToString(", ") { formatJavaByte(it.toInt() and 0xFF) }} };")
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
      appendLine("        return ((sumXk1 | k2) - (sum_xk1_mask(sumXk1, k2))) ^ MBA_XOR_MASK;")
      appendLine("    }")
      appendLine()
      appendLine("    static int branchlessPoisonMix32(int syndrome, int wordIdx, int domainTag) {")
      appendLine("        int oddFactor = ((((wordIdx & 7) << 1) + 1) ^ ((domainTag & 0xFF) << 4)) | 1;")
      appendLine("        int h = syndrome * oddFactor;")
      appendLine("        h ^= (h >>> 16);")
      appendLine("        h *= 0x85EBCA6B;")
      appendLine("        h ^= (h >>> 13);")
      appendLine("        h *= 0xC2B2AE35;")
      appendLine("        h ^= (h >>> 16);")
      appendLine("        return h;")
      appendLine("    }")
      appendLine()
      appendLine("    static byte[] unmaskDomainKey32(byte[] maskedKey32, int domainTag, int integritySyndrome) {")
      appendLine("        byte[] out = new byte[32];")
      appendLine("        for (int i = 0; i < 32; i++) {")
      appendLine("            int w = i >>> 2;")
      appendLine("            int laneShift = (3 - (i & 3)) << 3;")
      appendLine("            int poison = branchlessPoisonMix32(integritySyndrome, w, domainTag);")
      appendLine("            int a = (POLYMORPHIC_ARX_A[w] ^ (domainTag * 0x045D9F3B)) ^ poison;")
      appendLine("            int b = (POLYMORPHIC_ARX_B[7 - w] + (domainTag * 0x119DE1F3)) ^ Integer.rotateLeft(poison, 13);")
      appendLine("            int mba = mbaCombine(a, b, w ^ (domainTag << 4));")
      appendLine("            int mixedWord = Integer.rotateLeft(a ^ mba, (w * 5) + 3) + Integer.rotateRight(b ^ mba, (w * 3) + 1);")
      appendLine("            int preMask = (mixedWord >>> laneShift) & 0xFF;")
      appendLine("            int postMask = (mba >>> laneShift) & 0xFF;")
      appendLine("            int rot = ((i + domainTag) % 7) + 1;")
      appendLine("            int r = (maskedKey32[i] & 0xFF) ^ postMask;")
      appendLine("            int s = ((r >>> rot) | (r << (8 - rot))) & 0xFF;")
      appendLine("            int x0 = POLYMORPHIC_INV_SBOX[s] & 0xFF;")
      appendLine("            out[i] = (byte) (x0 ^ preMask);")
      appendLine("        }")
      appendLine("        return out;")
      appendLine("    }")
      appendLine()
      appendLine("    private static int sum_xk1_mask(int sumXk1, int k2) {")
      appendLine("        return sumXk1 & ~k2;")
      appendLine("    }")
      appendLine("}")
    }
    if (!javaGenFile.isFile || javaGenFile.readText(Charsets.UTF_8) != javaContent) {
      javaGenFile.writeText(javaContent, Charsets.UTF_8)
    }

    buildMarker16.fill(0)
    arxBlockA.fill(0)
    arxBlockB.fill(0)
    mbaBlock.fill(0)
    maskedBuildSecretDigest32.fill(0)
    maskedInnerStreamKey32.fill(0)
    maskedOuterAeadKey32.fill(0)
    maskedApkBindingKey32.fill(0)
    maskedFileContextKey32.fill(0)
    maskedConfigContextKey32.fill(0)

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
          if (!outSo.isFile || outSo.length() <= 64L || outSo.lastModified() < cppSourceFile.lastModified() || outSo.lastModified() < cppHeaderFile.lastModified()) {
            val proc = ProcessBuilder(
              compiler,
              "-shared",
              "-fPIC",
              "-O2",
              "-std=c++17",
              "-I${cppHeaderFile.parentFile.absolutePath}",
              "-I${jniInclude.absolutePath}",
              "-I${jniLinuxInclude.absolutePath}",
              cppSourceFile.absolutePath,
              "-o",
              outSo.absolutePath
            ).withoutBuildCredentials().redirectErrorStream(true).start()
            proc.waitFor()
          }
        }
      } catch (_: Throwable) {
      }
    }
  }
}

val buildVortexCore by tasks.registering {
  dependsOn(generatePolymorphicShield)
  val srcDir = nativeVortexCoreSrcDir
  val outputRoot = generatedJniLibsDirFile
  val cppSourceFile = layout.projectDirectory.file("src/main/cpp/vortex_shield_jni.cpp").asFile
  val cppHeaderFile = File(protectedOutputDir, "cpp/vortex_generated_polymorphic.h")
  inputs.dir(File(srcDir, "overlays"))
  inputs.dir(File(srcDir, "hev"))
  inputs.file(File(srcDir, "hev_stack.go"))
  inputs.dir(File(srcDir, "openvpn"))
  inputs.dir(File(srcDir, "ovpnwire"))
  inputs.file(File(srcDir, "openvpn_outbound.go"))
  inputs.files(
    File(srcDir, "build.sh"),
    File(srcDir, "prepare-go.sh"),
    File(srcDir, "go.mod"),
    File(srcDir, "go.sum"),
    File(srcDir, "main.go"),
    File(srcDir, "vortexcore.go"),
    File(srcDir, "goruntime-boottime-over-monotonic.diff"),
    cppSourceFile,
    cppHeaderFile
  )
  outputs.files(
    File(outputRoot, "arm64-v8a/libvortexcore.so"),
    File(outputRoot, "x86_64/libvortexcore.so"),
    File(outputRoot, "armeabi-v7a/libvortexcore.so"),
    File(outputRoot, "arm64-v8a/libhev-socks5-tunnel.so"),
    File(outputRoot, "x86_64/libhev-socks5-tunnel.so"),
    File(outputRoot, "armeabi-v7a/libhev-socks5-tunnel.so"),
    File(outputRoot, "arm64-v8a/libvortex_shield.so"),
    File(outputRoot, "x86_64/libvortex_shield.so"),
    File(outputRoot, "armeabi-v7a/libvortex_shield.so")
  )

  doLast {
    if (!srcDir.isDirectory || !File(srcDir, "go.mod").isFile || !File(srcDir, "main.go").isFile || !File(srcDir, "vortexcore.go").isFile) {
      throw GradleException("VortexCore Go source directory missing or incomplete at: ${srcDir.absolutePath}")
    }
    val sdkRoot = System.getenv("ANDROID_SDK_ROOT")?.takeIf { it.isNotBlank() }
      ?: System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }
      ?: "/opt/android/sdk"

    val collectNdkCandidates = {
      val list = mutableListOf<File>()
      System.getenv("NDK")?.takeIf { it.isNotBlank() }?.let { list.add(File(it)) }
      listOf("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME").forEach { envKey ->
        System.getenv(envKey)?.takeIf { it.isNotBlank() }?.let { ndkRoot ->
          list.add(File(ndkRoot, "toolchains/llvm/prebuilt/linux-x86_64"))
        }
      }
      list.add(File(sdkRoot, "ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64"))
      val ndkParent = File(sdkRoot, "ndk")
      if (ndkParent.isDirectory) {
        ndkParent.listFiles()
          ?.filter { it.isDirectory }
          ?.sortedByDescending { it.name }
          ?.forEach { dir ->
            list.add(File(dir, "toolchains/llvm/prebuilt/linux-x86_64"))
          }
      }
      list
    }

    var ndkToolchain = collectNdkCandidates().firstOrNull { File(it, "bin/aarch64-linux-android21-clang").canExecute() }
    if (ndkToolchain == null) {
      val sdkManager = File(sdkRoot, "cmdline-tools/latest/bin/sdkmanager")
      if (sdkManager.canExecute() && System.getenv("VORTEX_SIGNING_OFFLINE") != "1") {
        val installProc = ProcessBuilder("bash", "-c", "yes | \"${sdkManager.absolutePath}\" \"ndk;27.0.12077973\" >/dev/null")
          .withoutBuildCredentials()
          .redirectErrorStream(true)
          .start()
        installProc.waitFor()
        ndkToolchain = collectNdkCandidates().firstOrNull { File(it, "bin/aarch64-linux-android21-clang").canExecute() }
      }
    }
    if (ndkToolchain == null) {
      throw GradleException(
        "Android NDK LLVM toolchain not found. Install NDK 27.0.12077973 or set NDK=/path/to/ndk/toolchains/llvm/prebuilt/linux-x86_64."
      )
    }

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

    val goSrcStamp = maxOf(
      File(srcDir, "vortexcore.go").lastModified(),
      File(srcDir, "hev_stack.go").lastModified(),
      File(srcDir, "hev").walkTopDown().filter { it.isFile }.maxOf { it.lastModified() },
      File(srcDir, "openvpn_outbound.go").lastModified(),
      File(srcDir, "openvpn").walkTopDown().filter { it.isFile }.maxOf { it.lastModified() },
      File(srcDir, "ovpnwire").walkTopDown().filter { it.isFile }.maxOf { it.lastModified() },
      File(srcDir, "main.go").lastModified(),
      File(srcDir, "go.mod").lastModified(),
      File(srcDir, "go.sum").lastModified(),
      buildScript.lastModified(),
      File(srcDir, "overlays").walkTopDown().filter { it.isFile }.maxOf { it.lastModified() }
    )

    for ((abiName, goArch, targetTriple) in requiredAbis) {
      val ccBin = File(ndkToolchain, "bin/${targetTriple}21-clang")
      val cxxBin = File(ndkToolchain, "bin/${targetTriple}21-clang++")
      if (!ccBin.canExecute() || !cxxBin.canExecute()) {
        throw GradleException("Missing NDK clang compiler for ABI $abiName at: ${ccBin.absolutePath}")
      }
      val builtSo = File(outputRoot, "$abiName/libvortexcore.so")
      val hevSo = File(outputRoot, "$abiName/libhev-socks5-tunnel.so")
      if (!builtSo.isFile || builtSo.length() <= 64L || builtSo.lastModified() < goSrcStamp ||
          !hevSo.isFile || hevSo.length() <= 64L) {
        if (System.getenv("VORTEX_SIGNING_OFFLINE") == "1") {
          throw GradleException("Prepare the native libraries before offline signing.")
        }
        val proc = ProcessBuilder("bash", buildScript.absolutePath, abiName, "patch", outputRoot.absolutePath)
          .directory(srcDir)
          .withoutBuildCredentials()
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
      }

      for (binary in listOf(builtSo, hevSo)) {
        if (!binary.isFile || binary.length() <= 64L) {
          throw GradleException("buildVortexCore did not produce a valid binary at: ${binary.absolutePath}")
        }
        val header = ByteArray(4)
        binary.inputStream().use { it.read(header) }
        if (header[0] != 0x7F.toByte() || header[1] != 'E'.code.toByte() || header[2] != 'L'.code.toByte() || header[3] != 'F'.code.toByte()) {
          throw GradleException("Invalid ELF header in generated binary: ${binary.absolutePath}")
        }
      }

      if (cppSourceFile.exists()) {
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
          "-I${cppHeaderFile.parentFile.absolutePath}",
          cppSourceFile.absolutePath,
          "-o",
          outShieldSo.absolutePath
        ).withoutBuildCredentials().redirectErrorStream(true).start()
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

tasks.matching { it.name.startsWith("ksp") && (it.name.contains("UnitTest") || it.name.contains("AndroidTest")) }.configureEach {
  enabled = false
}

tasks.matching { it.name == "validateSigningRelease" }.configureEach {
  val ready = releaseSigner.isNotEmpty() && !releaseKeyPassword.isNullOrBlank()
  doFirst {
    if (!ready) throw GradleException("Release signing requires a keystore, alias upload and both passwords.")
  }
}

tasks.matching { it.name == "validateSigningDebug" }.configureEach {
  val ready = debugSigner.isNotEmpty()
  doFirst {
    if (!ready) throw GradleException("Create debug.keystore as described in gradle/BUILD.md.")
  }
}

// Inspect the actual packaged APK from both Android Studio and CI. The build
// input is read only during execution and never recorded as a task property.
androidComponents.onVariants(androidComponents.selector().withBuildType("release")) { variant ->
  val apkFolder = variant.artifacts.get(SingleArtifact.APK)
  val verify = tasks.register("verifyReleaseContents") {
    inputs.files(apkFolder)
    doLast {
      val apks = apkFolder.get().asFile.listFiles { file -> file.extension == "apk" }
      if (apks.isNullOrEmpty()) throw GradleException("Missing release APK.")
      for (apk in apks) {
        val count = ReleasePackage.verify(apk, releaseSigner, configuredBuildSecret())
        println("Verified release contents including $count DEX files.")
      }
    }
  }
  tasks.matching { it.name == "assembleRelease" }.configureEach { dependsOn(verify) }
}
