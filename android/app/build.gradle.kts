import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

providers.environmentVariable("APATE_ANDROID_BUILD_DIR").orNull?.let { layout.buildDirectory.set(file(it)) }

val releaseSigningEnvironment = mapOf(
    "storeFile" to providers.environmentVariable("APATE_RELEASE_STORE_FILE").orNull,
    "storePassword" to providers.environmentVariable("APATE_RELEASE_STORE_PASSWORD").orNull,
    "keyAlias" to providers.environmentVariable("APATE_RELEASE_KEY_ALIAS").orNull,
    "keyPassword" to providers.environmentVariable("APATE_RELEASE_KEY_PASSWORD").orNull,
)
val releaseSigningConfigured = releaseSigningEnvironment.values.all { !it.isNullOrBlank() }

val train = Properties().apply {
    rootProject.file("../release.properties").inputStream().use { load(it) }
}
val lfLab = providers.environmentVariable("APATE_LF_LAB").orNull == "1"

android {
    namespace = "com.apate.android"
    compileSdk = 36

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = train.getProperty("applicationId")
        ndk { abiFilters += "arm64-v8a" }
        minSdk = 26
        targetSdk = 36
        versionCode = train.getProperty("versionCode").toInt()
        versionName = train.getProperty("version")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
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

    signingConfigs {
        if (releaseSigningConfigured) {
            create("release") {
                storeFile = file(requireNotNull(releaseSigningEnvironment["storeFile"]))
                storePassword = requireNotNull(releaseSigningEnvironment["storePassword"])
                keyAlias = requireNotNull(releaseSigningEnvironment["keyAlias"])
                keyPassword = requireNotNull(releaseSigningEnvironment["keyPassword"])
                enableV1Signing = true
                enableV2Signing = true
            }
        }
    }

    buildTypes {
        getByName("debug") { applicationIdSuffix = ".debug" }
        getByName("release") {
            isMinifyEnabled = false
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
}

gradle.taskGraph.whenReady {
    val releaseTaskRequested = allTasks.any { task ->
        task.name.contains("release", ignoreCase = true)
    }
    if (releaseTaskRequested && lfLab) throw GradleException("LF experiments are debug-only")
    if (releaseTaskRequested && !releaseSigningConfigured) {
        throw GradleException(
            "Release signing requires APATE_RELEASE_STORE_FILE, " +
                "APATE_RELEASE_STORE_PASSWORD, APATE_RELEASE_KEY_ALIAS, and " +
                "APATE_RELEASE_KEY_PASSWORD. No unsigned release artifact was produced.",
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.exif)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)

    debugImplementation(libs.androidx.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}

tasks.withType<Test>().configureEach {
    listOf(
        "apate.real.input",
        "apate.real.expectedSha256",
        "apate.real.expectedSize",
    ).forEach { key ->
        System.getProperty(key)?.let { value -> systemProperty(key, value) }
    }
}

// Build the shared core in the same invocation as the APK. No checked-in .so.
val buildVault by tasks.registering(Exec::class) {
    inputs.file(rootProject.file("../release.properties"))
    val rustRoot = rootProject.file("../core")
    inputs.files(fileTree(rustRoot) {
        include("build-local.sh", "Cargo.lock", "Cargo.toml", "apate-mp4/src/**", "apate-mp4/Cargo.toml", "apate-core/src/**", "apate-core/Cargo.toml", "apate-jni/src/**", "apate-jni/Cargo.toml")
    })
    inputs.file(rootProject.file("scripts/build_vault.sh"))
    outputs.file(layout.buildDirectory.file("generated/vault/arm64-v8a/libapate_jni.so"))
    environment.keys.filter { it.startsWith("APATE_RELEASE_") }.forEach { environment.remove(it) }
    commandLine("bash", rootProject.file("scripts/build_vault.sh"))
}
android.sourceSets["main"].jniLibs.srcDir(layout.buildDirectory.dir("generated/vault"))
tasks.named("preBuild").configure { dependsOn(buildVault) }
