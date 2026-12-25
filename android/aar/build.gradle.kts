plugins {
    id("com.android.library") version "8.7.3"
    kotlin("android") version "2.0.21"
    `maven-publish`
}

group = "win.leancarve.leanroot"
version = "0.1.0"

android {
    namespace = "win.leancarve.leanroot"
    compileSdk = 35

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    sourceSets {
        getByName("main") {
            // Reads outputs produced by android/build-ndk.sh (default: ../../out/<abi>/libleanroot*.so)
            // or pre-staged binaries placed in src/main/jniLibs/<abi>/.
            jniLibs.srcDirs("src/main/jniLibs", "../../out")
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = project.group.toString()
            artifactId = "leanroot-android"
            version = project.version.toString()
            afterEvaluate {
                from(components["release"])
            }
            pom {
                name.set("leanroot-android")
                description.set("Prebuilt Android NDK binaries and Kotlin helpers for leanroot")
                licenses {
                    license {
                        name.set("Apache-2.0 OR MIT")
                    }
                }
            }
        }
    }
}
