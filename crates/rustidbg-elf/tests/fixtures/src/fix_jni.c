/* JNI fixture: JNI_OnLoad with RegisterNatives, natives found by symbol name,
 * mixed int/long/float/double arguments, strings, arrays, calls back into
 * Java, object creation and exceptions. */
#include "jni.h"

static jsize cstrlen(const char* s) {
    jsize n = 0;
    while (s[n]) n++;
    return n;
}

/* Registered in JNI_OnLoad as Native.mix(IJFDI)D. Arguments go in registers
 * and on the stack in different ways on the two ABIs. */
static jdouble mix(JNIEnv* env, jclass cls, jint a, jlong b, jfloat c, jdouble d, jint e) {
    (void)env;
    (void)cls;
    return (jdouble)a + (jdouble)b + (jdouble)c + d + (jdouble)e;
}

/* Registered as Native.scale(F)F. */
static jfloat scale(JNIEnv* env, jclass cls, jfloat x) {
    (void)env;
    (void)cls;
    return x * 2.5f;
}

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    JNIEnv* env;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass cls = (*env)->FindClass(env, "com/example/Native");
    if (!cls) return JNI_ERR;
    static const JNINativeMethod methods[] = {
        {"mix", "(IJFDI)D", (void*)mix},
        {"scale", "(F)F", (void*)scale},
    };
    if ((*env)->RegisterNatives(env, cls, methods, 2) != JNI_OK) return JNI_ERR;
    return JNI_VERSION_1_6;
}

/* "Hello, <name>!" */
JNIEXPORT jstring JNICALL Java_com_example_Native_greet(JNIEnv* env, jclass cls, jstring name) {
    (void)cls;
    const char* n = (*env)->GetStringUTFChars(env, name, NULL);
    char buf[128] = "Hello, ";
    jsize at = 7;
    for (jsize i = 0; n[i] && at < 120; i++) buf[at++] = n[i];
    buf[at++] = '!';
    buf[at] = 0;
    (*env)->ReleaseStringUTFChars(env, name, n);
    return (*env)->NewStringUTF(env, buf);
}

/* Sum the bytes, then set the first one to 42 (visible to the caller). */
JNIEXPORT jint JNICALL Java_com_example_Native_sumBytes(JNIEnv* env, jclass cls, jbyteArray arr) {
    (void)cls;
    jsize n = (*env)->GetArrayLength(env, arr);
    jbyte* b = (*env)->GetByteArrayElements(env, arr, NULL);
    jint sum = 0;
    for (jsize i = 0; i < n; i++) sum += b[i];
    if (n > 0) b[0] = 42;
    (*env)->ReleaseByteArrayElements(env, arr, b, 0);
    return sum;
}

/* Calls cb.compute(IJFD)I and the static Host.half(D)D. */
JNIEXPORT jint JNICALL Java_com_example_Native_callback(JNIEnv* env, jclass cls, jobject cb) {
    (void)cls;
    jclass cbc = (*env)->GetObjectClass(env, cb);
    jmethodID compute = (*env)->GetMethodID(env, cbc, "compute", "(IJFD)I");
    jint r = (*env)->CallIntMethod(env, cb, compute, 7, (jlong)1 << 33, 0.5f, 0.25);
    jclass host = (*env)->FindClass(env, "com/example/Host");
    jmethodID half = (*env)->GetStaticMethodID(env, host, "half", "(D)D");
    jdouble h = (*env)->CallStaticDoubleMethod(env, host, half, 9.0);
    return r + (jint)(h * 2.0);
}

/* new Point(3, 4), then point.x += 10 through the field. */
JNIEXPORT jobject JNICALL Java_com_example_Native_makePoint(JNIEnv* env, jclass cls) {
    (void)cls;
    jclass pc = (*env)->FindClass(env, "com/example/Point");
    jmethodID init = (*env)->GetMethodID(env, pc, "<init>", "(II)V");
    jobject p = (*env)->NewObject(env, pc, init, 3, 4);
    jfieldID x = (*env)->GetFieldID(env, pc, "x", "I");
    (*env)->SetIntField(env, p, x, (*env)->GetIntField(env, p, x) + 10);
    return p;
}

/* Instance native: this.value * k. */
JNIEXPORT jlong JNICALL Java_com_example_Counter_times(JNIEnv* env, jobject self, jlong k) {
    jclass c = (*env)->GetObjectClass(env, self);
    jfieldID f = (*env)->GetFieldID(env, c, "value", "J");
    return (*env)->GetLongField(env, self, f) * k;
}

/* Overloaded natives use the long symbol name. */
JNIEXPORT jint JNICALL Java_com_example_Native_over__I(JNIEnv* env, jclass cls, jint a) {
    (void)env;
    (void)cls;
    return a + 1;
}

JNIEXPORT jint JNICALL Java_com_example_Native_over__Ljava_lang_String_2(JNIEnv* env, jclass cls, jstring s) {
    (void)cls;
    return (*env)->GetStringLength(env, s);
}

/* Throws IllegalStateException(msg). */
JNIEXPORT void JNICALL Java_com_example_Native_fail(JNIEnv* env, jclass cls, jstring msg) {
    (void)cls;
    const char* m = (*env)->GetStringUTFChars(env, msg, NULL);
    jclass ex = (*env)->FindClass(env, "java/lang/IllegalStateException");
    (*env)->ThrowNew(env, ex, m);
    (*env)->ReleaseStringUTFChars(env, msg, m);
}

/* Calls Host.boom(), which throws; catches it and returns its message length. */
JNIEXPORT jint JNICALL Java_com_example_Native_catchIt(JNIEnv* env, jclass cls) {
    (void)cls;
    jclass host = (*env)->FindClass(env, "com/example/Host");
    jmethodID boom = (*env)->GetStaticMethodID(env, host, "boom", "()V");
    (*env)->CallStaticVoidMethod(env, host, boom);
    if (!(*env)->ExceptionCheck(env)) return -1;
    jthrowable t = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    jclass tc = (*env)->GetObjectClass(env, t);
    jmethodID gm = (*env)->GetMethodID(env, tc, "getMessage", "()Ljava/lang/String;");
    jstring m = (jstring)(*env)->CallObjectMethod(env, t, gm);
    const char* s = (*env)->GetStringUTFChars(env, m, NULL);
    jint n = cstrlen(s);
    (*env)->ReleaseStringUTFChars(env, m, s);
    return n;
}

/* Calls a Java method nobody implements (strict mode reports it). */
JNIEXPORT jint JNICALL Java_com_example_Native_unknown(JNIEnv* env, jclass cls) {
    jmethodID m = (*env)->GetStaticMethodID(env, cls, "notThere", "(I)I");
    jint r = (*env)->CallStaticIntMethod(env, cls, m, 1);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -2;
    }
    return r;
}
