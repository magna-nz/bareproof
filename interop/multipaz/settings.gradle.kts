pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
        google() // com.android.keyattestation, a runtime dependency of multipaz-jvm
    }
}

rootProject.name = "multipaz-harness"
