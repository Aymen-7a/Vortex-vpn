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
    // These plugin coordinates are published to Central, not the Android/Google repository.
    exclusiveContent {
      forRepository { mavenCentral() }
      filter {
        includeModule("org.jetbrains.kotlin", "compose-compiler-gradle-plugin")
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
