# R8 optimizes application code. Keep only the names used outside normal calls.
-renamesourcefileattribute SourceFile
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
}

# JNI looks up native methods by their exported name. Java helpers can shrink.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Room, configuration models and preferences must survive app upgrades.
-keep class com.github.vortexvpn.database.** { *; }
-keep class com.github.vortexvpn.xrayconfig.** { *; }
-keep class com.github.vortexvpn.tunnel.OpenVpnProfile { *; }
-keep class com.github.vortexvpn.tunnel.VortexTunnelSettings { *; }

# Gson reads exposed members by field name and relies on their generic signatures.
# Keep JSON names and default constructors while letting R8 rename the Java types.
-keep,allowobfuscation class com.github.vortexvpn.service.sharing.SharePayload { <init>(); }
-keep,allowobfuscation class com.github.vortexvpn.service.sharing.SharePayload$* { <init>(); }
-keep,allowobfuscation class com.github.vortexvpn.service.sharing.VortexFileCodec$VtxManifest { <init>(); }
-keep,allowobfuscation class com.github.vortexvpn.service.sharing.VortexFileCodec$FileDigestEntry { <init>(); }
-keepclassmembers class com.github.vortexvpn.service.sharing.** {
    @com.google.gson.annotations.Expose <fields>;
}

# Android recreates fragments, retained state and scheduled work by reflection.
-keep class * extends androidx.fragment.app.Fragment { public <init>(); }
-keepclassmembers class * extends androidx.lifecycle.ViewModel { public <init>(...); }
-keep class * extends androidx.work.ListenableWorker { public <init>(...); }

# Reflection and provider registration in third-party libraries.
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
