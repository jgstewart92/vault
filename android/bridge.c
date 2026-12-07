/* The Android app's way into vault: session.c's requests as bytes (UTF-8 JSON both ways, so no Java string conversion
   touches the text), one at a time across the app's threads. */
#include "../session.h"
#include "../crypto.h"
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t one = PTHREAD_MUTEX_INITIALIZER;

static char *bytes_of(JNIEnv *env, jbyteArray array, size_t *size)
{
    *size = array ? (size_t)(*env)->GetArrayLength(env, array) : 0;
    char *copy = malloc(*size + 1);
    if (!copy) return NULL;
    if (*size) (*env)->GetByteArrayRegion(env, array, 0, (jsize)*size, (jbyte *)copy);
    copy[*size] = 0;
    return copy;
}

static jbyteArray array_of(JNIEnv *env, const char *data, size_t size)
{
    jbyteArray out = (*env)->NewByteArray(env, (jsize)size);
    if (out && size) (*env)->SetByteArrayRegion(env, out, 0, (jsize)size, (const jbyte *)data);
    return out;
}

static void forget(char *data, size_t size)
{
    if (!data) return;
    wipe(data, size);
    free(data);
}

JNIEXPORT void JNICALL Java_org_jste_vault_Native_start(JNIEnv *env, jclass c, jbyteArray path, jbyteArray version)
{
    (void)c;
    size_t n, m;
    char *p = bytes_of(env, path, &n), *v = bytes_of(env, version, &m);
    static char kept[64];
    if (v) { strncpy(kept, v, sizeof kept - 1); free(v); }
    pthread_mutex_lock(&one);
    if (p) session_start(p, kept);
    pthread_mutex_unlock(&one);
    free(p);
}

JNIEXPORT jbyteArray JNICALL Java_org_jste_vault_Native_request(JNIEnv *env, jclass c, jbyteArray request)
{
    (void)c;
    size_t n;
    char *in = bytes_of(env, request, &n);
    Buf out = {.secret = true};
    pthread_mutex_lock(&one);
    if (in) session_request(in, n, true, &out);
    pthread_mutex_unlock(&one);
    forget(in, n);
    jbyteArray reply = out.data ? array_of(env, out.data, out.size) : array_of(env, "{\"ok\":false,\"error\":\"out of memory\"}", 35);
    buf_free(&out);
    return reply;
}

/* "+report" imported, "-report" not, "?report" a file password is wanted (a Bitwarden export protected by one: none
   given, or a wrong one); password null when none was asked yet */
JNIEXPORT jbyteArray JNICALL Java_org_jste_vault_Native_importBytes(JNIEnv *env, jclass c, jbyteArray data, jbyteArray password)
{
    (void)c;
    size_t n, pn = 0;
    char *in = bytes_of(env, data, &n), *pw = password ? bytes_of(env, password, &pn) : NULL;
    char report[800] = "out of memory";
    bool ask = false;
    pthread_mutex_lock(&one);
    bool ok = in && (!password || pw) && session_import(in, n, pw, &ask, report, sizeof report);
    pthread_mutex_unlock(&one);
    forget(in, n);
    if (pw) forget(pw, pn);
    char line[840];
    size_t size = (size_t)snprintf(line, sizeof line, "%s%s", ok ? "+" : ask ? "?" : "-", report);
    return array_of(env, line, size < sizeof line ? size : sizeof line - 1);
}

JNIEXPORT jboolean JNICALL Java_org_jste_vault_Native_unlocked(JNIEnv *env, jclass c)
{
    (void)env; (void)c;
    pthread_mutex_lock(&one);
    session_tick();
    bool open = session_unlocked();
    pthread_mutex_unlock(&one);
    return open ? JNI_TRUE : JNI_FALSE;
}
