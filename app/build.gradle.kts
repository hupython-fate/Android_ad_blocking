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
    // BouncyCastle:HTTPS MITM 的证书生成
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
}
