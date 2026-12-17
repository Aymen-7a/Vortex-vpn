pluginManagement {
  resolutionStrategy {
    eachPlugin {
      val version = requested.version ?: return@eachPlugin
      // Resolve the pinned official implementations directly rather than fetching their marker POMs.
      when (requested.id.id) {
        "org.jetbrains.kotlin.plugin.compose" ->
          useModule("org.jetbrains.kotlin:compose-compiler-gradle-plugin:$version")
        "com.google.devtools.ksp" ->
          useModule("com.google.devtools.ksp:symbol-processing-gradle-plugin:$version")
      }
    }
  }
  repositories {
    // Reproducible, publisher-byte seed for the exact Compose plugin used by CI.
    exclusiveContent {
      forRepository {
        maven {
          name = "PinnedComposeCompilerPlugin"
          url = uri(settingsDir.resolve("gradle/ci-maven"))
        }
      }
      filter { includeVersion("org.jetbrains.kotlin", "compose-compiler-gradle-plugin", "2.2.10") }
    }
    // KSP is published to Central, not the Android/Google repository.
    exclusiveContent {
      forRepository { mavenCentral() }
      filter {
        includeGroup("com.google.devtools.ksp")
      }
    }
    google {
      content {
        includeGroupByRegex("com\\.android.*")
        includeGroupByRegex("com\\.google.*")
        includeGroupByRegex("androidx.*")
      }
    }
    mavenCentral()
    gradlePluginPortal()
  }
}

dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    google {
      content { excludeGroup("com.google.devtools.ksp") }
    }
    mavenCentral()
  }
}

rootProject.name = "Vortex VPN"

include(":app")

