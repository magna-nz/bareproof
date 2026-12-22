plugins {
    kotlin("jvm") version "2.2.21" // the version Multipaz 0.103.0 is built with
    application
}

dependencies {
    implementation("org.multipaz:multipaz-jvm:0.103.0")
    // Multipaz finds ML-DSA in BouncyCastle by reflection but does not depend on it for the JVM.
    implementation("org.bouncycastle:bcprov-jdk18on:1.83")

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
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
