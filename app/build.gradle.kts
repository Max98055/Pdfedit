plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "com.example.pdftool"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.example.pdftool"
        minSdk = 24
        targetSdk = 34
        versionCode = 1
        versionName = "0.1"
    }

    buildFeatures {
        compose = true
    }
    composeOptions {
        kotlinCompilerExtensionVersion = "1.6.0"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    kotlinOptions { jvmTarget = "11" }
}

dependencies {
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.activity:activity-compose:1.9.0")
    implementation("androidx.compose.ui:ui:1.6.0")
    implementation("androidx.compose.material:material:1.6.0")
    implementation("androidx.compose.ui:ui-tooling-preview:1.6.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")

    // PDFBox-Android (rendering + low-level PDF operations)
    implementation("com.tom-roush:pdfbox-android:2.0.27.0")

    // ML Kit on-device text recognition
    implementation("com.google.mlkit:text-recognition:16.0.0")

    // BouncyCastle for CMS / PKCS#7 verification and OCSP
    implementation("org.bouncycastle:bcprov-jdk15on:1.76")
    implementation("org.bouncycastle:bcpkix-jdk15on:1.76")

    // OkHttp for OCSP HTTP transport
    implementation("com.squareup.okhttp3:okhttp:4.11.0")

    // Optional: image loading for Compose preview, etc.
    implementation("io.coil-kt:coil-compose:2.4.0")
}
