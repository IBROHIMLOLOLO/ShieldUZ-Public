import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

val localProps = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        file.inputStream().use { load(it) }
    }
}

fun String.cleanConfigValue(): String =
    this.trim().removeSurrounding("\"").removeSurrounding("'").trim()

fun readConfig(key: String): String {
    val fromLocal = localProps.getProperty(key)?.cleanConfigValue().orEmpty()
    if (fromLocal.isNotEmpty()) return fromLocal
    return System.getenv(key)?.cleanConfigValue().orEmpty()
}

fun String.asBuildConfigString(): String {
    val escaped = this.replace("\\", "\\\\").replace("\"", "\\\"")
    return "\"$escaped\""
}

val supabaseUrl = readConfig("SUPABASE_URL").trimEnd('/')
val supabaseAnonKey = readConfig("SUPABASE_ANON_KEY")
val virusTotalApiKey = readConfig("VIRUSTOTAL_API_KEY")
val malwareBazaarApiKey = readConfig("MALWAREBAZAAR_API_KEY")

val keystorePath = readConfig("KEYSTORE_PATH")
val keystorePassword = readConfig("KEYSTORE_PASSWORD")
val keyAliasValue = readConfig("KEY_ALIAS")
val keyPasswordValue = readConfig("KEY_PASSWORD")
val hasReleaseSigning = keystorePath.isNotEmpty() &&
    keystorePassword.isNotEmpty() &&
    keyAliasValue.isNotEmpty() &&
    keyPasswordValue.isNotEmpty() &&
    file(keystorePath).exists()

android {
    namespace = "uz.shielduz.guard"
    compileSdk = 35

    defaultConfig {
        applicationId = "uz.shielduz.guard"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }

        buildConfigField("String", "SUPABASE_URL", supabaseUrl.asBuildConfigString())
        buildConfigField("String", "SUPABASE_ANON_KEY", supabaseAnonKey.asBuildConfigString())
        buildConfigField("String", "VIRUSTOTAL_API_KEY", virusTotalApiKey.asBuildConfigString())
        buildConfigField("String", "MALWAREBAZAAR_API_KEY", malwareBazaarApiKey.asBuildConfigString())
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = keystorePassword
                keyAlias = keyAliasValue
                keyPassword = keyPasswordValue
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            isMinifyEnabled = false
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.security.crypto)

    implementation(libs.okhttp)
    implementation(libs.okhttp.logging)

    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    debugImplementation(libs.androidx.compose.ui.tooling)
}
