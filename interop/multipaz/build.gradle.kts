plugins {
    kotlin("jvm") version "2.2.21" // the version Multipaz 0.103.0 is built with
    application
}

dependencies {
    implementation("org.multipaz:multipaz-jvm:0.103.0")
    // Multipaz finds ML-DSA in BouncyCastle by reflection but does not depend on it for the JVM.
    implementation("org.bouncycastle:bcprov-jdk18on:1.83")
    // Already Multipaz's own dependencies, at its versions; named here because the harness calls them.
    implementation("io.ktor:ktor-client-core:3.3.3")
    implementation("io.ktor:ktor-client-java:3.3.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    // ProvisioningModel gets its key store on Dispatchers.Main, which a plain JVM does not have.
    runtimeOnly("org.jetbrains.kotlinx:kotlinx-coroutines-swing:1.10.2")

    testImplementation(platform("org.junit:junit-bom:5.13.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        optIn.add("kotlin.time.ExperimentalTime") // Multipaz's API uses kotlin.time.Instant
    }
}

dependencyLocking {
    lockAllConfigurations()
}

application {
    mainClass.set("bareproof.interop.MainKt")
}

// So that `gradle run --args="check some/dir"` resolves the path against this folder.
tasks.named<JavaExec>("run") {
    workingDir = projectDir
}

tasks.test {
    useJUnitPlatform()
    workingDir = projectDir
    // Test classes run side by side, each fork in its own JVM.
    maxParallelForks = (Runtime.getRuntime().availableProcessors() / 2).coerceIn(1, 4)
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
