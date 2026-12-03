import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val localModelAssets = layout.buildDirectory.dir("generated/varcoModelAssets")
val portraitAssets = layout.buildDirectory.dir("generated/varcoPortraitAssets")
// The public portrait bundle is shared with iOS; its index and JPEG hashes are checked at runtime.
val stagePortraits = tasks.register<Sync>("stagePortraits") {
    from(rootProject.file("../ios/Varco/Resources/Portraits")) { into("Portraits") }
    into(portraitAssets)
}
val stageLocalModels = tasks.register<Sync>("stageLocalModels") {
    from(rootProject.file("../models")) {
        include("manifest.json", "assets/*.onnx")
    }
    into(localModelAssets)
}

// The release key lives outside the repository; without it the release build is unsigned.
val releaseKeyFile = file(System.getProperty("user.home") + "/.android/varco-release/keystore.properties")
val releaseKey = if (releaseKeyFile.exists()) {
    Properties().also { properties -> releaseKeyFile.inputStream().use { properties.load(it) } }
} else null

android {
    namespace = "it.tesifhe.varco"
    compileSdk = 37
    defaultConfig {
        // Same identifier as the iOS bundle; the code namespace above stays it.tesifhe.varco.
        applicationId = "dev.giorgiobrullo.varco"
        minSdk = 26
        targetSdk = 37
        versionCode = 4
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += listOf("arm64-v8a") }
    }
    buildFeatures { compose = true; buildConfig = true }
    signingConfigs {
        if (releaseKey != null) create("release") {
            storeFile = file(releaseKey.getProperty("storeFile"))
            storePassword = releaseKey.getProperty("storePassword")
            keyAlias = releaseKey.getProperty("keyAlias")
            keyPassword = releaseKey.getProperty("keyPassword")
        }
    }
    buildTypes {
        // -PparitaSuTelefono: a debug build that installs next to the release app already on a phone.
        debug { if (project.hasProperty("paritaSuTelefono")) applicationIdSuffix = ".prova" }
        // Cleartext: res/xml/network_security_config.xml, overridden in src/debug.
        release {
            if (releaseKey != null) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // Staged by the Sync tasks before preBuild; AGP 9 takes the resolved folders.
    sourceSets["main"].assets.srcDir(localModelAssets.get().asFile)
    sourceSets["main"].assets.srcDir(portraitAssets.get().asFile)
    sourceSets["androidTest"].assets.srcDir("../../models/fixtures")
    androidResources { noCompress += "onnx" }
    packaging {
        jniLibs { useLegacyPackaging = false }
        resources.excludes += setOf("META-INF/AL2.0", "META-INF/LGPL2.1")
    }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

tasks.named("preBuild").configure { dependsOn(stageLocalModels, stagePortraits) }

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.09.00")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.1")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    // 1.5 is the first line where the Material 3 Expressive components are public.
    implementation("androidx.compose.material3:material3:1.5.0-beta01")
    implementation("androidx.compose.material:material-icons-extended")
    // Window size classes and the list-detail layout (Sessioni beside the open session).
    implementation("androidx.compose.material3.adaptive:adaptive:1.3.0")
    implementation("androidx.compose.material3.adaptive:adaptive-layout:1.3.0")
    implementation("androidx.compose.material3.adaptive:adaptive-navigation:1.3.0")
    implementation("androidx.lifecycle:lifecycle-process:2.9.1")
    implementation("androidx.camera:camera-core:1.4.2")
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.microsoft.onnxruntime:onnxruntime-android:1.22.0")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
