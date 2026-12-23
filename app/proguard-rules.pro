# Keep kotlinx.serialization generated serializers & classes
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class uz.shielduz.guard.data.model.**$$serializer { *; }
-keepclassmembers class uz.shielduz.guard.data.model.** {
    *** Companion;
}
-keepclasseswithmembers class uz.shielduz.guard.data.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# OkHttp
-dontwarn okhttp3.**
-dontwarn okio.**
-keepnames class okhttp3.internal.publicsuffix.PublicSuffixDatabase

# Tink / EncryptedSharedPreferences
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-keepclassmembers class * extends com.google.crypto.tink.shaded.protobuf.GeneratedMessageLite {
    <fields>;
}

# Preserve line numbers for clean crash reports
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
