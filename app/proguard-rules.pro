# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# ==============================================================================
# Vortex VPN — R8 Full Mode, Anti-Tamper & Log Stripping Rules (Pillar 1.2)
# ==============================================================================

# 1. Strip Android Log calls (d, v, i, w) in release builds to prevent port/IP leakage
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
}

# 2. Protect Shield V4 C++ / Go Native JNI Bridges
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class com.github.vortexvpn.service.sharing.VortexNativeBridge { *; }
-keep class com.github.vortexvpn.service.sharing.VortexNativeBridge$* { *; }
-keep class com.github.vortexvpn.service.sharing.VortexPolymorphicGenerated { *; }

# 3. Protect Core Data Models, Room Entities/DAOs, Gson Models, ViewModels, Fragments, Activities, Services & Workers under R8 Full Mode
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keepclassmembers class * implements java.io.Serializable { *; }
-keep class com.github.vortexvpn.database.** { *; }
-keep class com.github.vortexvpn.xrayconfig.** { *; }
-keep class com.github.vortexvpn.service.sharing.** { *; }
-keep class com.github.vortexvpn.** { *; }
-keepclassmembers class com.github.vortexvpn.** {
    <init>(...);
    *;
}
-keep class * extends androidx.lifecycle.ViewModel {
    <init>(...);
    *;
}
-keep class * extends androidx.lifecycle.AndroidViewModel {
    <init>(...);
    *;
}
-keep class * extends androidx.work.ListenableWorker {
    <init>(...);
    *;
}

# 4. Gson, Guava TypeToken, JSch, BouncyCastle, SQLCipher, and AndroidX Security Crypto Rules
-keep class com.google.gson.reflect.TypeToken
-keep class * extends com.google.gson.reflect.TypeToken
-keep class com.google.common.reflect.TypeToken
-keep class * extends com.google.common.reflect.TypeToken
-keep public class * implements java.lang.reflect.Type
-keep class com.jcraft.jsch.** { *; }
-keep class org.bouncycastle.** { *; }
-keep class net.zetetic.database.** { *; }
-keep interface net.zetetic.database.** { *; }
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-dontwarn com.jcraft.jsch.**
-dontwarn org.bouncycastle.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**



# Persistent payload preferences and OpenVPN JSON passed to the native core.
-keep class com.github.vortexvpn.tunnel.OpenVpnProfile { *; }
-keep class com.github.vortexvpn.tunnel.VortexTunnelSettings { *; }
