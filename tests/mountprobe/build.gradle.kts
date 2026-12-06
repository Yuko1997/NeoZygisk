plugins {
    // AGP is already on the build classpath through the root build.
    id("com.android.application")
}

android {
    namespace = "org.neozygisk.mountprobe"
    compileSdk = rootProject.extra["androidCompileSdkVersion"] as Int
    buildToolsVersion = rootProject.extra["androidBuildToolsVersion"] as String

    defaultConfig {
        applicationId = "org.neozygisk.mountprobe"
        minSdk = rootProject.extra["androidMinSdkVersion"] as Int
        targetSdk = rootProject.extra["androidTargetSdkVersion"] as Int
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = rootProject.extra["androidSourceCompatibility"] as JavaVersion
        targetCompatibility = rootProject.extra["androidTargetCompatibility"] as JavaVersion
    }

    lint {
        abortOnError = false
    }
}
