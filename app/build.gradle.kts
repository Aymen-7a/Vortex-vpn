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
    // Local baseline: 52. Official GitHub signed builds use a monotonically increasing
    // VORTEX_VERSION_CODE derived from the release workflow run number.
    versionCode = System.getenv("VORTEX_VERSION_CODE")?.toIntOrNull() ?: 52
    versionName = "2.0.2"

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
      useLegacyPackaging = true
    }
  }
  testOptions { unitTests { isIncludeAndroidResources = true } }
  lint {
    abortOnError = false
    checkReleaseBuilds = false
  }
  dependenciesInfo {
    includeInApk = false
    includeInBundle = true
  }
}

// Configure the Secrets Gradle Plugin to use .env and .env.example files
// to match the convention used in Web projects.
secrets {
  propertiesFileName = ".env"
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
val defaultReleaseKeystoreFile = file("${rootDir}/my-upload-key.jks")

val ensureNativeLibs by tasks.registering {
  val arm64So = arm64SoFile
  val x86So = x86SoFile
  doLast {
    val expectedArm64Sha256 = "21c1ff02f2252408c0435a3b09beeb95fb3229d96f1d36455fb603919cbc85a8"
    val expectedX86Sha256 = "53f96a1aed7db5421399ba45a16f9183c92589c5247cfb3ba450f7f14605e74d"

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

    val arm64Valid = arm64So.exists() && sha256Hex(arm64So) == expectedArm64Sha256
    val x86Valid = x86So.exists() && sha256Hex(x86So) == expectedX86Sha256

    if (!arm64Valid || !x86Valid) {
      arm64So.parentFile.mkdirs()
      x86So.parentFile.mkdirs()
      val tmpApk = File(System.getProperty("java.io.tmpdir"), "xivpn-universal.apk")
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

    val actualArm64Sha = if (arm64So.exists()) sha256Hex(arm64So) else "missing"
    val actualX86Sha = if (x86So.exists()) sha256Hex(x86So) else "missing"
    if (actualArm64Sha != expectedArm64Sha256) {
      throw GradleException("SHA-256 verification failed for arm64-v8a/libxivpn.so: expected $expectedArm64Sha256, got $actualArm64Sha")
    }
    if (actualX86Sha != expectedX86Sha256) {
      throw GradleException("SHA-256 verification failed for x86_64/libxivpn.so: expected $expectedX86Sha256, got $actualX86Sha")
    }
  }
}

tasks.matching { it.name == "preBuild" }.configureEach {
  dependsOn(ensureNativeLibs)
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
