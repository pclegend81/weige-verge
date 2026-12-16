#ifdef __ANDROID__
#include <jni.h>
#include <stdlib.h>

extern void WeigeSetSecret(char* secret);
extern int WeigeStartCore(char* homeDir, char* configPath, int tunFd);
extern void WeigeStopCore(void);
extern int WeigeIsRunning(void);
extern char* WeigeGetLastError(void);
extern char* WeigeGetLogsJson(void);
extern void WeigeClearLogs(void);
extern void WeigeFreeString(char* p);

JNIEXPORT void JNICALL
Java_io_github_weige_verge_WeigeCoreNative_setSecret(
    JNIEnv* env, jclass clazz, jstring secret) {
    (void)clazz;
    if (env == NULL || secret == NULL) {
        WeigeSetSecret(NULL);
        return;
    }
    const char* s = (*env)->GetStringUTFChars(env, secret, NULL);
    if (s == NULL) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return;
    }
    WeigeSetSecret((char*)s);
    (*env)->ReleaseStringUTFChars(env, secret, s);
}

JNIEXPORT jint JNICALL
Java_io_github_weige_verge_WeigeCoreNative_startCore(
    JNIEnv* env, jclass clazz, jstring homeDir, jstring configPath, jint tunFd) {
    if (env == NULL || homeDir == NULL || configPath == NULL) {
        return (jint)-3;
    }
    const char* h = (*env)->GetStringUTFChars(env, homeDir, NULL);
    if (h == NULL) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return (jint)-3;
    }
    const char* c = (*env)->GetStringUTFChars(env, configPath, NULL);
    if (c == NULL) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        (*env)->ReleaseStringUTFChars(env, homeDir, h);
        return (jint)-3;
    }
    int res = WeigeStartCore((char*)h, (char*)c, (int)tunFd);
    (*env)->ReleaseStringUTFChars(env, homeDir, h);
    (*env)->ReleaseStringUTFChars(env, configPath, c);
    return (jint)res;
}

JNIEXPORT void JNICALL
Java_io_github_weige_verge_WeigeCoreNative_stopCore(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    WeigeStopCore();
}

JNIEXPORT jboolean JNICALL
Java_io_github_weige_verge_WeigeCoreNative_isRunning(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    return WeigeIsRunning() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_io_github_weige_verge_WeigeCoreNative_getLastError(JNIEnv* env, jclass clazz) {
    if (env == NULL) return NULL;
    (void)clazz;
    char* s = WeigeGetLastError();
    jstring out = (*env)->NewStringUTF(env, s ? s : "");
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        out = (*env)->NewStringUTF(env, "");
    }
    if (s != NULL) {
        WeigeFreeString(s);
    }
    return out;
}

JNIEXPORT jstring JNICALL
Java_io_github_weige_verge_WeigeCoreNative_getLogsJson(JNIEnv* env, jclass clazz) {
    if (env == NULL) return NULL;
    (void)clazz;
    char* s = WeigeGetLogsJson();
    jstring out = (*env)->NewStringUTF(env, s ? s : "[]");
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        out = (*env)->NewStringUTF(env, "[]");
    }
    if (s != NULL) {
        WeigeFreeString(s);
    }
    return out;
}

JNIEXPORT void JNICALL
Java_io_github_weige_verge_WeigeCoreNative_clearLogs(JNIEnv* env, jclass clazz) {
    WeigeClearLogs();
}
#endif
