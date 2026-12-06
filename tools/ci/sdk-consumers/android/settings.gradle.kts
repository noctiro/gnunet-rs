pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

val (sdkGroup, sdkArtifact) = providers.gradleProperty("gnunetNodeCoordinate").get().split(':')
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository {
                maven { url = uri(settingsDir.resolve("publication/maven")) }
            }
            filter { includeModule(sdkGroup, sdkArtifact) }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "gnunet-sdk-consumer"
