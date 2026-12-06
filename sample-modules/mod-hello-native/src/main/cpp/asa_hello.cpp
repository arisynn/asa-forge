#include <jni.h>
#include <android/log.h>

#define LOG_TAG "AsaMod_HelloNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

extern "C" JNIEXPORT jstring JNICALL
Java_com_asaforge_samples_hello_HelloNativeModule_nativeGetGreeting(
    JNIEnv* env,
    jclass /* clazz */
) {
    return env->NewStringUTF("Asa Forge Native Module v1.0.0 (ARM64, 16KB ELF, Android 16)");
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* /* vm */, void* /* reserved */) {
    LOGI("JNI_OnLoad executed in libasa_hello.so");
    return JNI_VERSION_1_6;
}
