// 根构建脚本:只声明插件版本,不在根模块应用。
// AGP 9.x 起 Kotlin 编译已内置,无需再声明 kotlin-android 插件。
plugins {
    id("com.android.application") version "9.1.1" apply false
}
