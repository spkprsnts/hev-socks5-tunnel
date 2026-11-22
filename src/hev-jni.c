/*
 ============================================================================
 Name        : hev-jni.c
 Author      : hev <r@hev.cc>
 Copyright   : Copyright (c) 2019 - 2023 hev
 Description : Jave Native Interface
 ============================================================================
 */

#ifdef ANDROID

#include <jni.h>
#include <pthread.h>
#include <stdatomic.h>

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>

#include "hev-main.h"
#include "hev-socks5-tunnel.h"

#include "hev-jni.h"

/* clang-format off */
#ifndef PKGNAME
#define PKGNAME hev/htproxy
#endif
#ifndef CLSNAME
#define CLSNAME TProxyService
#endif
/* clang-format on */

#define STR(s) STR_ARG (s)
#define STR_ARG(c) #c
#define N_ELEMENTS(arr) (sizeof (arr) / sizeof ((arr)[0]))

typedef struct _ThreadData ThreadData;

struct _ThreadData
{
    char *path;
    int fd;
};

static atomic_int is_running;
static int thread_joinable;
static JavaVM *java_vm;
static pthread_t work_thread;
static pthread_mutex_t mutex;
static pthread_key_t current_jni_env;

static jboolean native_start_service (JNIEnv *env, jobject thiz,
                                      jstring conig_path, jint fd);
static jboolean native_stop_service (JNIEnv *env, jobject thiz);
static jboolean native_is_running (JNIEnv *env, jobject thiz);
static jlongArray native_get_stats (JNIEnv *env, jobject thiz);

static JNINativeMethod native_methods[] = {
    { "TProxyStartService", "(Ljava/lang/String;I)Z",
      (void *)native_start_service },
    { "TProxyStopService", "()Z", (void *)native_stop_service },
    { "TProxyIsRunning", "()Z", (void *)native_is_running },
    { "TProxyGetStats", "()[J", (void *)native_get_stats },
};

/* static boolean checkConnection(int proto, byte[] src, int srcPort,
 *                                byte[] dst, int dstPort), if the class has it */
static jclass filter_class;
static jmethodID filter_method;

static void
detach_current_thread (void *env)
{
    (*java_vm)->DetachCurrentThread (java_vm);
}

/*
 * The filter is called from lwIP on a task's own stack, which ART doesn't know
 * as the thread's stack - calling into Java from there is unsafe. A thread of
 * its own makes the call while the tunnel thread waits for the answer.
 */
typedef struct _FilterRequest FilterRequest;

struct _FilterRequest
{
    int proto;
    int alen;
    int src_port;
    int dst_port;
    int result;
    int done;
    unsigned char src[16];
    unsigned char dst[16];
};

static pthread_mutex_t filter_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t filter_cond = PTHREAD_COND_INITIALIZER;
static pthread_once_t filter_once = PTHREAD_ONCE_INIT;
static FilterRequest *filter_request;
static int filter_thread_ok;

static jbyteArray
new_byte_array (JNIEnv *env, const unsigned char *data, int len)
{
    jbyteArray array = (*env)->NewByteArray (env, len);

    if (array)
        (*env)->SetByteArrayRegion (env, array, 0, len, (const jbyte *)data);

    return array;
}

static int
call_filter (JNIEnv *env, FilterRequest *req)
{
    jbyteArray src_array, dst_array;
    jboolean allowed = JNI_FALSE;

    src_array = new_byte_array (env, req->src, req->alen);
    dst_array = new_byte_array (env, req->dst, req->alen);
    if (src_array && dst_array)
        allowed = (*env)->CallStaticBooleanMethod (
            env, filter_class, filter_method, req->proto, src_array,
            req->src_port, dst_array, req->dst_port);

    if ((*env)->ExceptionCheck (env)) {
        (*env)->ExceptionClear (env);
        allowed = JNI_FALSE;
    }

    if (src_array)
        (*env)->DeleteLocalRef (env, src_array);
    if (dst_array)
        (*env)->DeleteLocalRef (env, dst_array);

    return allowed == JNI_TRUE;
}

static void *
filter_thread_handler (void *data)
{
    JNIEnv *env = NULL;

    pthread_mutex_lock (&filter_mutex);
    if ((*java_vm)->AttachCurrentThreadAsDaemon (java_vm, &env, NULL) !=
        JNI_OK) {
        filter_thread_ok = 0;
        pthread_cond_broadcast (&filter_cond);
        pthread_mutex_unlock (&filter_mutex);
        return NULL;
    }

    for (;;) {
        FilterRequest *req;
        int result;

        while (!filter_request || filter_request->done)
            pthread_cond_wait (&filter_cond, &filter_mutex);

        req = filter_request;
        pthread_mutex_unlock (&filter_mutex);
        result = call_filter (env, req);
        pthread_mutex_lock (&filter_mutex);

        req->result = result;
        req->done = 1;
        pthread_cond_broadcast (&filter_cond);
    }

    return NULL;
}

static void
start_filter_thread (void)
{
    pthread_t thread;

    filter_thread_ok = 1;
    if (pthread_create (&thread, NULL, filter_thread_handler, NULL) != 0) {
        filter_thread_ok = 0;
        return;
    }
    pthread_detach (thread);
}

/* Fails closed: a flow that couldn't be checked is dropped. */
static int
jni_filter_connection (int proto, const unsigned char *src, int alen,
                       int src_port, const unsigned char *dst, int dst_port)
{
    FilterRequest req = { 0 };
    int result = 0;

    if (alen > (int)sizeof (req.src))
        return 0;

    req.proto = proto;
    req.alen = alen;
    req.src_port = src_port;
    req.dst_port = dst_port;
    memcpy (req.src, src, alen);
    memcpy (req.dst, dst, alen);

    pthread_once (&filter_once, start_filter_thread);

    pthread_mutex_lock (&filter_mutex);
    while (filter_thread_ok && filter_request)
        pthread_cond_wait (&filter_cond, &filter_mutex);

    if (filter_thread_ok) {
        filter_request = &req;
        pthread_cond_broadcast (&filter_cond);
        while (filter_thread_ok && !req.done)
            pthread_cond_wait (&filter_cond, &filter_mutex);
        filter_request = NULL;
        pthread_cond_broadcast (&filter_cond);
        result = req.done && req.result;
    }
    pthread_mutex_unlock (&filter_mutex);

    return result;
}

jint
JNI_OnLoad (JavaVM *vm, void *reserved)
{
    JNIEnv *env = NULL;
    jclass klass;
    jint res;

    java_vm = vm;
    res = (*vm)->GetEnv (vm, (void **)&env, JNI_VERSION_1_4);
    if (res != JNI_OK)
        return JNI_ERR;

    klass = (*env)->FindClass (env, STR (PKGNAME) "/" STR (CLSNAME));
    if (!klass)
        return JNI_ERR;
    res = (*env)->RegisterNatives (env, klass, native_methods,
                                   N_ELEMENTS (native_methods));
    if (res < 0) {
        (*env)->DeleteLocalRef (env, klass);
        return JNI_ERR;
    }

    /* Looked up here: the tunnel thread's FindClass can't see app classes. */
    filter_method = (*env)->GetStaticMethodID (env, klass, "checkConnection",
                                               "(I[BI[BI)Z");
    if (filter_method)
        filter_class = (*env)->NewGlobalRef (env, klass);
    else
        (*env)->ExceptionClear (env);
    (*env)->DeleteLocalRef (env, klass);

    pthread_key_create (&current_jni_env, detach_current_thread);
    pthread_mutex_init (&mutex, NULL);

    if (filter_class)
        hev_socks5_tunnel_set_filter (jni_filter_connection);

    return JNI_VERSION_1_4;
}

static void *
thread_handler (void *data)
{
    ThreadData *tdata = data;

    hev_socks5_tunnel_main (tdata->path, tdata->fd);

    atomic_store_explicit (&is_running, 0, memory_order_release);

    free (tdata->path);
    free (tdata);

    return NULL;
}

static jboolean
native_start_service (JNIEnv *env, jobject thiz, jstring config_path, jint fd)
{
    const jbyte *bytes;
    ThreadData *tdata;
    int res;
    jboolean result = JNI_FALSE;

    pthread_mutex_lock (&mutex);

    if (atomic_load_explicit (&is_running, memory_order_acquire))
        goto exit;

    if (thread_joinable) {
        pthread_join (work_thread, NULL);
        thread_joinable = 0;
    }

    tdata = malloc (sizeof (ThreadData));
    if (!tdata)
        goto exit;
    tdata->fd = fd;

    bytes = (const jbyte *)(*env)->GetStringUTFChars (env, config_path, NULL);
    if (!bytes) {
        free (tdata);
        goto exit;
    }
    tdata->path = strdup ((const char *)bytes);
    (*env)->ReleaseStringUTFChars (env, config_path, (const char *)bytes);
    if (!tdata->path) {
        free (tdata);
        goto exit;
    }

    atomic_store_explicit (&is_running, 1, memory_order_release);
    res = pthread_create (&work_thread, NULL, thread_handler, tdata);
    if (res != 0) {
        atomic_store_explicit (&is_running, 0, memory_order_release);
        free (tdata->path);
        free (tdata);
        goto exit;
    }

    thread_joinable = 1;
    result = JNI_TRUE;
exit:
    pthread_mutex_unlock (&mutex);
    return result;
}

static jboolean
native_stop_service (JNIEnv *env, jobject thiz)
{
    int res = 0;

    pthread_mutex_lock (&mutex);

    if (!thread_joinable)
        goto exit;

    if (atomic_load_explicit (&is_running, memory_order_acquire))
        hev_socks5_tunnel_quit ();
    res = pthread_join (work_thread, NULL);

    thread_joinable = 0;
    atomic_store_explicit (&is_running, 0, memory_order_release);
exit:
    pthread_mutex_unlock (&mutex);
    return res == 0 ? JNI_TRUE : JNI_FALSE;
}

static jboolean
native_is_running (JNIEnv *env, jobject thiz)
{
    return atomic_load_explicit (&is_running, memory_order_acquire) ? JNI_TRUE :
                                                                      JNI_FALSE;
}

static jlongArray
native_get_stats (JNIEnv *env, jobject thiz)
{
    size_t tx_packets, rx_packets, tx_bytes, rx_bytes;
    jlongArray res;
    jlong array[4];

    hev_socks5_tunnel_stats (&tx_packets, &tx_bytes, &rx_packets, &rx_bytes);
    array[0] = tx_packets;
    array[1] = tx_bytes;
    array[2] = rx_packets;
    array[3] = rx_bytes;

    res = (*env)->NewLongArray (env, 4);
    (*env)->SetLongArrayRegion (env, res, 0, 4, array);

    return res;
}

#endif /* ANDROID */
