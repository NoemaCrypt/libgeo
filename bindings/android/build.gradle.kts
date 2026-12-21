plugins {
    id("com.android.library") version "8.5.2"
}

android {
    namespace = "com.geocoin.libgeo"
    compileSdk = 34
    ndkVersion = (project.findProperty("libgeoNdkVersion") as String?) ?: "26.3.11579264"

    defaultConfig {
        minSdk = 23
        consumerProguardFiles("consumer-rules.pro")

        externalNativeBuild {
            cmake {
                arguments(
                    "-DANDROID_STL=c++_shared",
                    "-DLIBGEO_BUILD_TESTS=OFF",
                    "-DLIBGEO_BUILD_SHARED=ON",
                    "-DLIBGEO_BUILD_STATIC=OFF"
                )
                abiFilters("arm64-v8a", "armeabi-v7a", "x86_64")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    externalNativeBuild {
        cmake {
            path = file("CMakeLists.txt")
            version = "3.22.1"
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}
