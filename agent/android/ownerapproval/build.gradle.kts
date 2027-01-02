plugins {
    id("com.android.application")
}
android {
    namespace = "app.commandcore.ownerapproval"
    compileSdk = 35
    defaultConfig {
        applicationId = "app.commandcore.ownerapproval"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-pilot"
        buildConfigField("boolean", "OWNER_APPROVAL_LAB", "false")
    }
    buildFeatures { buildConfig = true }
    buildTypes {
        create("lab") {
            initWith(getByName("release"))
            applicationIdSuffix = ".lab"
            versionNameSuffix = "-lab"
            buildConfigField("boolean", "OWNER_APPROVAL_LAB", "true")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    implementation("com.google.code.gson:gson:2.11.0")
    testImplementation("junit:junit:4.13.2")
}
