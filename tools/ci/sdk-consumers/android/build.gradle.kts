plugins {
    id("com.android.application") version "9.5.3"
}

val sdkCompile = providers.gradleProperty("sdkCompile").get().toInt()
android {
    enableKotlin = false
    namespace = "org.gnunet.consumer"
    compileSdk = sdkCompile
    buildToolsVersion = providers.gradleProperty("sdkBuildTools").get()
    ndkVersion = providers.gradleProperty("sdkNdk").get()
    defaultConfig {
        applicationId = "org.gnunet.consumer"
        minSdk = providers.gradleProperty("sdkMin").get().toInt()
        targetSdk = sdkCompile
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // The consumer verifies that these bytes match the published AAR.
    packaging.jniLibs.keepDebugSymbols += "**/libgnunet_node_android.so"
    testOptions {
        managedDevices {
            localDevices {
                create("nodeSmoke") {
                    device = "Pixel 2"
                    sdkVersion = providers.gradleProperty("sdkConsumerApi").get().toInt()
                    systemImageSource = "aosp-atd"
                    require64Bit = true
                }
            }
        }
    }
}

dependencies {
    implementation(providers.gradleProperty("gnunetNodeCoordinate").get())
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("junit:junit:4.13.2")
}
