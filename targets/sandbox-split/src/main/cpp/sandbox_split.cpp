#include <jni.h>
#include <android/log.h>

extern "C" JNIEXPORT jstring JNICALL
Java_com_asaforge_sandbox_split_SandboxSplitActivity_nativeSplitHostBanner(
    JNIEnv* env,
    jobject /* thiz */
) {
    return env->NewStringUTF("Host Split Native OK (libsandbox_split.so in arm64_v8a split, 16KB ELF)");
}
