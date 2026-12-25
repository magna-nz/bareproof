plugins {
    id("com.android.application") version "8.13.1" // the versions Multipaz 0.103.0 is built with
    kotlin("android") version "2.2.21"
}

// The code that deletes each credential before its answer is sent is the desktop harness's own.
val shared by tasks.registering(Sync::class) {
    from("../multipaz/src/main/kotlin") { include("bareproof/interop/SingleUse.kt") }
    into(layout.buildDirectory.dir("shared"))
}

android {
    namespace = "bareproof.phone"
    compileSdk { version = release(37) { minorApiLevel = 2 } }
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "bareproof.phone.test"
        minSdk = 26
        targetSdk = 36
        versionName = "test"
        versionCode = 1
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging { resources { excludes += listOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/{AL2.0,LGPL2.1}") } }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        optIn.add("kotlin.time.ExperimentalTime")
    }
    sourceSets.named("main") { kotlin.srcDir(shared) }
}

dependencies {
    implementation("org.multipaz:multipaz-android:0.103.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.83") // Multipaz finds ML-DSA in it by reflection.
    implementation("io.ktor:ktor-client-core:3.3.3")
    implementation("io.ktor:ktor-client-okhttp:3.3.3")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("androidx.work:work-runtime-ktx:2.10.5")
}
