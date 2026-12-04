/* JNI coverage fixture: Cover.run() calls every JNIEnv slot (except
 * FatalError, in Cover.fatal()) and every JavaVM function, checking results.
 * It returns 0, or the line of the first failed check.
 *
 * The host provides com/example/Obj with, for each return type T:
 *   T getT(int, long, float, double)        instance and static, returning (T)(sum of args)
 *   <init>(int, long, float, double)        stores the sum in field "sum" (J)
 * The arguments are always (1, 2, 3.0f, 4.0), so every result is 10. */
#include "jni.h"

static int fail_line;
#define CHECK(c)                                   \
    do {                                           \
        if (!(c) && !fail_line) fail_line = __LINE__; \
    } while (0)

#define E (*env)
#define ARGS 1, (jlong)2, 3.0f, 4.0

static int is_ten_string(JNIEnv* env, jobject o) {
    if (!o) return 0;
    const char* s = E->GetStringUTFChars(env, o, NULL);
    int ok = s[0] == '1' && s[1] == '0' && s[2] == 0;
    E->ReleaseStringUTFChars(env, o, s);
    return ok;
}

/* va_list helpers for the V variants. */
#define V_HELPERS(T, jt)                                                         \
    static jt v_##T(JNIEnv* env, jobject o, jmethodID m, ...) {                  \
        va_list ap;                                                              \
        va_start(ap, m);                                                         \
        jt r = E->Call##T##MethodV(env, o, m, ap);                               \
        va_end(ap);                                                              \
        return r;                                                                \
    }                                                                            \
    static jt nv_##T(JNIEnv* env, jobject o, jclass c, jmethodID m, ...) {       \
        va_list ap;                                                              \
        va_start(ap, m);                                                         \
        jt r = E->CallNonvirtual##T##MethodV(env, o, c, m, ap);                  \
        va_end(ap);                                                              \
        return r;                                                                \
    }                                                                            \
    static jt sv_##T(JNIEnv* env, jclass c, jmethodID m, ...) {                  \
        va_list ap;                                                              \
        va_start(ap, m);                                                         \
        jt r = E->CallStatic##T##MethodV(env, c, m, ap);                         \
        va_end(ap);                                                              \
        return r;                                                                \
    }

V_HELPERS(Object, jobject)
V_HELPERS(Boolean, jboolean)
V_HELPERS(Byte, jbyte)
V_HELPERS(Char, jchar)
V_HELPERS(Short, jshort)
V_HELPERS(Int, jint)
V_HELPERS(Long, jlong)
V_HELPERS(Float, jfloat)
V_HELPERS(Double, jdouble)

static void v_Void(JNIEnv* env, jobject o, jmethodID m, ...) {
    va_list ap;
    va_start(ap, m);
    E->CallVoidMethodV(env, o, m, ap);
    va_end(ap);
}
static void nv_Void(JNIEnv* env, jobject o, jclass c, jmethodID m, ...) {
    va_list ap;
    va_start(ap, m);
    E->CallNonvirtualVoidMethodV(env, o, c, m, ap);
    va_end(ap);
}
static void sv_Void(JNIEnv* env, jclass c, jmethodID m, ...) {
    va_list ap;
    va_start(ap, m);
    E->CallStaticVoidMethodV(env, c, m, ap);
    va_end(ap);
}
static jobject new_v(JNIEnv* env, jclass c, jmethodID m, ...) {
    va_list ap;
    va_start(ap, m);
    jobject r = E->NewObjectV(env, c, m, ap);
    va_end(ap);
    return r;
}

/* All 9 calls (virtual, nonvirtual, static x ..., V, A) for one type. */
#define TEST_CALLS(T, jt, rsig, OK)                                                   \
    do {                                                                              \
        jmethodID m = E->GetMethodID(env, objc, "get" #T, "(IJFD)" rsig);             \
        jmethodID sm = E->GetStaticMethodID(env, objc, "get" #T, "(IJFD)" rsig);      \
        CHECK(m && sm);                                                               \
        jt r;                                                                         \
        r = E->Call##T##Method(env, obj, m, ARGS);                                    \
        CHECK(OK);                                                                    \
        r = v_##T(env, obj, m, ARGS);                                                 \
        CHECK(OK);                                                                    \
        r = E->Call##T##MethodA(env, obj, m, args);                                   \
        CHECK(OK);                                                                    \
        r = E->CallNonvirtual##T##Method(env, obj, objc, m, ARGS);                    \
        CHECK(OK);                                                                    \
        r = nv_##T(env, obj, objc, m, ARGS);                                          \
        CHECK(OK);                                                                    \
        r = E->CallNonvirtual##T##MethodA(env, obj, objc, m, args);                   \
        CHECK(OK);                                                                    \
        r = E->CallStatic##T##Method(env, objc, sm, ARGS);                            \
        CHECK(OK);                                                                    \
        r = sv_##T(env, objc, sm, ARGS);                                              \
        CHECK(OK);                                                                    \
        r = E->CallStatic##T##MethodA(env, objc, sm, args);                           \
        CHECK(OK);                                                                    \
    } while (0)

#define TEST_FIELD(T, jt, fsig, val, SAME)                         \
    do {                                                           \
        jfieldID f = E->GetFieldID(env, objc, "f" #T, fsig);       \
        jfieldID sf = E->GetStaticFieldID(env, objc, "s" #T, fsig); \
        CHECK(f && sf);                                            \
        E->Set##T##Field(env, obj, f, val);                        \
        jt got = E->Get##T##Field(env, obj, f);                    \
        CHECK(SAME);                                               \
        E->SetStatic##T##Field(env, objc, sf, val);                \
        got = E->GetStatic##T##Field(env, objc, sf);               \
        CHECK(SAME);                                               \
    } while (0)

#define TEST_ARRAY(T, jt)                                             \
    do {                                                              \
        jt##Array a = E->New##T##Array(env, 4);                       \
        CHECK(a && E->GetArrayLength(env, a) == 4);                   \
        jt in[4] = {1, 2, 3, 4};                                      \
        jt out[4] = {0, 0, 0, 0};                                     \
        E->Set##T##ArrayRegion(env, a, 0, 4, in);                     \
        E->Get##T##ArrayRegion(env, a, 1, 2, out);                    \
        CHECK(out[0] == (jt)2 && out[1] == (jt)3);                    \
        jboolean copy = 0;                                            \
        jt* el = E->Get##T##ArrayElements(env, a, &copy);             \
        CHECK(el && copy && el[3] == (jt)4);                          \
        el[3] = (jt)9;                                                \
        E->Release##T##ArrayElements(env, a, el, 0);                  \
        E->Get##T##ArrayRegion(env, a, 3, 1, out);                    \
        CHECK(out[0] == (jt)9);                                       \
        el = E->Get##T##ArrayElements(env, a, NULL);                  \
        el[0] = (jt)7;                                                \
        E->Release##T##ArrayElements(env, a, el, JNI_ABORT);          \
        E->Get##T##ArrayRegion(env, a, 0, 1, out);                    \
        CHECK(out[0] == (jt)1);                                       \
        E->Get##T##ArrayRegion(env, a, 3, 2, out);                    \
        CHECK(E->ExceptionCheck(env));                                \
        E->ExceptionClear(env);                                       \
    } while (0)

static jint registered(JNIEnv* env, jclass c) {
    (void)env;
    (void)c;
    return 77;
}

static int calls_and_fields(JNIEnv* env) {
    jclass objc = E->FindClass(env, "com/example/Obj");
    CHECK(objc != NULL);
    jobject obj = E->AllocObject(env, objc);
    CHECK(obj && E->IsInstanceOf(env, obj, objc));
    CHECK(E->IsInstanceOf(env, obj, E->FindClass(env, "java/lang/Object")));
    CHECK(E->IsInstanceOf(env, NULL, objc));
    CHECK(E->IsSameObject(env, E->GetObjectClass(env, obj), objc));

    jvalue args[4];
    args[0].i = 1;
    args[1].j = 2;
    args[2].f = 3.0f;
    args[3].d = 4.0;

    TEST_CALLS(Object, jobject, "Ljava/lang/String;", is_ten_string(env, r));
    TEST_CALLS(Boolean, jboolean, "Z", r == JNI_TRUE);
    TEST_CALLS(Byte, jbyte, "B", r == 10);
    TEST_CALLS(Char, jchar, "C", r == 10);
    TEST_CALLS(Short, jshort, "S", r == 10);
    TEST_CALLS(Int, jint, "I", r == 10);
    TEST_CALLS(Long, jlong, "J", r == 10);
    TEST_CALLS(Float, jfloat, "F", r == 10.0f);
    TEST_CALLS(Double, jdouble, "D", r == 10.0);
    {
        jmethodID m = E->GetMethodID(env, objc, "getVoid", "(IJFD)V");
        jmethodID sm = E->GetStaticMethodID(env, objc, "getVoid", "(IJFD)V");
        E->CallVoidMethod(env, obj, m, ARGS);
        v_Void(env, obj, m, ARGS);
        E->CallVoidMethodA(env, obj, m, args);
        E->CallNonvirtualVoidMethod(env, obj, objc, m, ARGS);
        nv_Void(env, obj, objc, m, ARGS);
        E->CallNonvirtualVoidMethodA(env, obj, objc, m, args);
        E->CallStaticVoidMethod(env, objc, sm, ARGS);
        sv_Void(env, objc, sm, ARGS);
        E->CallStaticVoidMethodA(env, objc, sm, args);
        /* Each void call adds its argument sum to Obj.voidSum. */
        jfieldID vs = E->GetStaticFieldID(env, objc, "voidSum", "J");
        CHECK(E->GetStaticLongField(env, objc, vs) == 90);
    }

    /* Constructors. */
    jmethodID init = E->GetMethodID(env, objc, "<init>", "(IJFD)V");
    jfieldID sum = E->GetFieldID(env, objc, "sum", "J");
    jobject o1 = E->NewObject(env, objc, init, ARGS);
    jobject o2 = new_v(env, objc, init, ARGS);
    jobject o3 = E->NewObjectA(env, objc, init, args);
    CHECK(E->GetLongField(env, o1, sum) == 10);
    CHECK(E->GetLongField(env, o2, sum) == 10);
    CHECK(E->GetLongField(env, o3, sum) == 10);

    /* Fields. */
    jobject sv = E->NewStringUTF(env, "field");
    TEST_FIELD(Object, jobject, "Ljava/lang/String;", sv, E->IsSameObject(env, got, sv));
    TEST_FIELD(Boolean, jboolean, "Z", JNI_TRUE, got == JNI_TRUE);
    TEST_FIELD(Byte, jbyte, "B", -5, got == -5);
    TEST_FIELD(Char, jchar, "C", 0xe9, got == 0xe9);
    TEST_FIELD(Short, jshort, "S", -300, got == -300);
    TEST_FIELD(Int, jint, "I", -70000, got == -70000);
    TEST_FIELD(Long, jlong, "J", -(jlong)0x10000000000, got == -(jlong)0x10000000000);
    TEST_FIELD(Float, jfloat, "F", 1.5f, got == 1.5f);
    TEST_FIELD(Double, jdouble, "D", -2.25, got == -2.25);

    /* Reflection. */
    jmethodID m = E->GetMethodID(env, objc, "getInt", "(IJFD)I");
    jobject rm = E->ToReflectedMethod(env, objc, m, JNI_FALSE);
    CHECK(rm && E->FromReflectedMethod(env, rm) == m);
    jfieldID fi = E->GetFieldID(env, objc, "fInt", "I");
    jobject rf = E->ToReflectedField(env, objc, fi, JNI_FALSE);
    CHECK(rf && E->FromReflectedField(env, rf) == fi);

    /* Natives registered at run time are callable from "Java". */
    JNINativeMethod nm = {"registered", "()I", (void*)registered};
    CHECK(E->RegisterNatives(env, objc, &nm, 1) == JNI_OK);
    jmethodID rmid = E->GetStaticMethodID(env, objc, "registered", "()I");
    CHECK(E->CallStaticIntMethod(env, objc, rmid) == 77);
    CHECK(E->UnregisterNatives(env, objc) == JNI_OK);
    return 0;
}

static void strings(JNIEnv* env) {
    const jchar units[] = {'h', 0xe9, 0, 'x'};
    jstring s = E->NewString(env, units, 4);
    CHECK(E->GetStringLength(env, s) == 4);
    CHECK(E->GetStringUTFLength(env, s) == 1 + 2 + 2 + 1); /* NUL is C0 80 */
    jboolean copy = 0;
    const jchar* c = E->GetStringChars(env, s, &copy);
    CHECK(copy && c[1] == 0xe9 && c[2] == 0 && c[3] == 'x');
    E->ReleaseStringChars(env, s, c);
    const char* u = E->GetStringUTFChars(env, s, NULL);
    CHECK((unsigned char)u[1] == 0xc3 && (unsigned char)u[3] == 0xc0 && (unsigned char)u[4] == 0x80);
    E->ReleaseStringUTFChars(env, s, u);
    jchar reg[2];
    E->GetStringRegion(env, s, 1, 2, reg);
    CHECK(reg[0] == 0xe9 && reg[1] == 0);
    char ureg[8];
    E->GetStringUTFRegion(env, s, 3, 1, ureg);
    CHECK(ureg[0] == 'x' && ureg[1] == 0);
    E->GetStringRegion(env, s, 3, 5, reg);
    CHECK(E->ExceptionCheck(env));
    E->ExceptionClear(env);
    const jchar* cr = E->GetStringCritical(env, s, NULL);
    CHECK(cr[0] == 'h');
    E->ReleaseStringCritical(env, s, cr);
    CHECK(E->NewStringUTF(env, NULL) == NULL);
}

static void arrays(JNIEnv* env) {
    TEST_ARRAY(Boolean, jboolean);
    TEST_ARRAY(Byte, jbyte);
    TEST_ARRAY(Char, jchar);
    TEST_ARRAY(Short, jshort);
    TEST_ARRAY(Int, jint);
    TEST_ARRAY(Long, jlong);
    TEST_ARRAY(Float, jfloat);
    TEST_ARRAY(Double, jdouble);

    jintArray ia = E->NewIntArray(env, 3);
    jint* crit = (jint*)E->GetPrimitiveArrayCritical(env, ia, NULL);
    crit[2] = 5;
    E->ReleasePrimitiveArrayCritical(env, ia, crit, 0);
    jint back = 0;
    E->GetIntArrayRegion(env, ia, 2, 1, &back);
    CHECK(back == 5);

    jclass sc = E->FindClass(env, "java/lang/String");
    jstring init = E->NewStringUTF(env, "init");
    jobjectArray oa = E->NewObjectArray(env, 3, sc, init);
    CHECK(E->GetArrayLength(env, oa) == 3);
    CHECK(E->IsSameObject(env, E->GetObjectArrayElement(env, oa, 1), init));
    jstring other = E->NewStringUTF(env, "other");
    E->SetObjectArrayElement(env, oa, 2, other);
    CHECK(E->IsSameObject(env, E->GetObjectArrayElement(env, oa, 2), other));
    E->GetObjectArrayElement(env, oa, 3);
    CHECK(E->ExceptionCheck(env));
    E->ExceptionClear(env);
    CHECK(E->NewIntArray(env, -1) == NULL && E->ExceptionCheck(env));
    E->ExceptionClear(env);
}

static void classes_refs_exceptions(JNIEnv* env) {
    CHECK(E->GetVersion(env) == JNI_VERSION_1_6);
    jbyte nothing = 0;
    jclass defined = E->DefineClass(env, "com/example/Defined", NULL, &nothing, 0);
    CHECK(defined && E->IsSameObject(env, defined, E->FindClass(env, "com/example/Defined")));

    jclass rte = E->FindClass(env, "java/lang/RuntimeException");
    jclass exc = E->FindClass(env, "java/lang/Exception");
    jclass thr = E->FindClass(env, "java/lang/Throwable");
    CHECK(E->IsSameObject(env, E->GetSuperclass(env, rte), exc));
    CHECK(E->GetSuperclass(env, E->FindClass(env, "java/lang/Object")) == NULL);
    CHECK(E->IsAssignableFrom(env, rte, thr));
    CHECK(!E->IsAssignableFrom(env, thr, rte));

    /* Exceptions. */
    jthrowable t = (jthrowable)E->AllocObject(env, rte);
    CHECK(E->Throw(env, t) == 0);
    CHECK(E->ExceptionCheck(env));
    CHECK(E->IsSameObject(env, E->ExceptionOccurred(env), t));
    E->ExceptionDescribe(env); /* prints and clears */
    CHECK(!E->ExceptionCheck(env));
    CHECK(E->ThrowNew(env, rte, "boom") == 0);
    CHECK(E->ExceptionCheck(env));
    E->ExceptionClear(env);
    CHECK(E->ExceptionOccurred(env) == NULL);

    /* References. */
    CHECK(E->PushLocalFrame(env, 16) == 0);
    jstring inner = E->NewStringUTF(env, "in frame");
    jstring kept = (jstring)E->PopLocalFrame(env, inner);
    CHECK(E->GetStringUTFLength(env, kept) == 8);
    CHECK(E->EnsureLocalCapacity(env, 100) == 0);
    jobject g = E->NewGlobalRef(env, kept);
    CHECK(E->GetObjectRefType(env, g) == JNIGlobalRefType);
    CHECK(E->IsSameObject(env, g, kept));
    E->DeleteGlobalRef(env, g);
    jobject l = E->NewLocalRef(env, kept);
    CHECK(E->GetObjectRefType(env, l) == JNILocalRefType);
    E->DeleteLocalRef(env, l);
    CHECK(E->GetObjectRefType(env, l) == JNIInvalidRefType);
    jweak w = E->NewWeakGlobalRef(env, kept);
    CHECK(E->GetObjectRefType(env, w) == JNIWeakGlobalRefType);
    CHECK(!E->IsSameObject(env, w, NULL));
    E->DeleteWeakGlobalRef(env, w);
    CHECK(E->IsSameObject(env, NULL, NULL));

    CHECK(E->MonitorEnter(env, kept) == 0);
    CHECK(E->MonitorExit(env, kept) == 0);

    /* Direct buffers. */
    static char buf[16];
    jobject bb = E->NewDirectByteBuffer(env, buf, 16);
    CHECK(E->GetDirectBufferAddress(env, bb) == buf);
    CHECK(E->GetDirectBufferCapacity(env, bb) == 16);
    CHECK(E->GetDirectBufferAddress(env, kept) == NULL);
    CHECK(E->GetDirectBufferCapacity(env, kept) == -1);
}

static void java_vm(JNIEnv* env) {
    JavaVM* vm = NULL;
    CHECK(E->GetJavaVM(env, &vm) == JNI_OK && vm);
    JNIEnv* e2 = NULL;
    CHECK((*vm)->GetEnv(vm, (void**)&e2, JNI_VERSION_1_6) == JNI_OK && e2 == env);
    CHECK((*vm)->GetEnv(vm, (void**)&e2, 0x00010009) == JNI_EVERSION);
    JNIEnv* e3 = NULL;
    CHECK((*vm)->AttachCurrentThread(vm, &e3, NULL) == JNI_OK && e3 == env);
    e3 = NULL;
    CHECK((*vm)->AttachCurrentThreadAsDaemon(vm, &e3, NULL) == JNI_OK && e3 == env);
    CHECK((*vm)->DetachCurrentThread(vm) == JNI_OK);
    CHECK((*vm)->DestroyJavaVM(vm) == JNI_OK);
}

JNIEXPORT jint JNICALL Java_com_example_Cover_run(JNIEnv* env, jclass cls) {
    (void)cls;
    fail_line = 0;
    calls_and_fields(env);
    strings(env);
    arrays(env);
    classes_refs_exceptions(env);
    java_vm(env);
    return fail_line;
}

JNIEXPORT void JNICALL Java_com_example_Cover_fatal(JNIEnv* env, jclass cls) {
    (void)cls;
    E->FatalError(env, "fatal from native code");
}
