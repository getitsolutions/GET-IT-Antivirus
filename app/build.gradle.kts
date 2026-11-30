plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.mobisafe.app"
    compileSdk = 35

    // Every GitHub build gets a higher version number, so phones can update in place.
    val buildNumber = (System.getenv("BUILD_NUMBER") ?: "1").toInt()
    val cloudUrl = System.getenv("MOBISAFE_CLOUD_URL") ?: (project.findProperty("mobisafeCloudUrl") as String? ?: "")
    val updateRepo = System.getenv("MOBISAFE_UPDATE_REPO") ?: "getitsolutions/GET-IT-Antivirus"

    defaultConfig {
        applicationId = "com.mobisafe.app"
        minSdk = 26
        targetSdk = 35
        versionCode = buildNumber
        versionName = "1.$buildNumber"
        buildConfigField("String", "CLOUD_URL", "\"$cloudUrl\"")
        buildConfigField("String", "UPDATE_REPO", "\"$updateRepo\"")
    }

    // One fixed signing key, so each new APK installs as an update over the old one.
    // For public distribution, set MOBISAFE_KEYSTORE_* (GitHub secrets) to use your own private key.
    signingConfigs {
        create("mobisafe") {
            val ks = System.getenv("MOBISAFE_KEYSTORE_FILE")
            storeFile = if (ks.isNullOrBlank()) file("mobisafe-dev.keystore") else file(ks)
            storePassword = System.getenv("MOBISAFE_KEYSTORE_PASSWORD") ?: "mobisafe"
            keyAlias = System.getenv("MOBISAFE_KEY_ALIAS") ?: "mobisafe"
            keyPassword = System.getenv("MOBISAFE_KEY_PASSWORD") ?: "mobisafe"
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("mobisafe")
        }
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("mobisafe")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += setOf("/META-INF/{AL2.0,LGPL2.1}", "META-INF/versions/9/module-info.class")
        }
    }
    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.android.material:material:1.12.0")
    // Reads the file list inside RAR archives (RAR4). RAR5 is reported as "can't inspect".
    implementation("com.github.junrar:junrar:7.5.5")
}
