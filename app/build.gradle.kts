plugins {
    id("com.android.application")
}

android {
    namespace = "com.example.adblock"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.example.adblock"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // 首版先不加外部依赖,验证工具链后逐步引入。
}
