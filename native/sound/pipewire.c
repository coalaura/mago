#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <pipewire/pipewire.h>
#include <spa/param/audio/format-utils.h>
#include "audio.h"

// Keep the VM usable on hosts without PipeWire, including headless runners.
#define API(X) \
    X(pw_init) X(pw_properties_new) \
    X(pw_thread_loop_new) X(pw_thread_loop_get_loop) X(pw_thread_loop_start) \
    X(pw_thread_loop_lock) X(pw_thread_loop_unlock) X(pw_thread_loop_stop) X(pw_thread_loop_destroy) \
    X(pw_stream_new_simple) X(pw_stream_connect) X(pw_stream_destroy) X(pw_stream_get_state) \
    X(pw_stream_dequeue_buffer) X(pw_stream_queue_buffer)

#define DECLARE(name) static __typeof__(name) *fn_##name;
API(DECLARE)

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int available;

static void load(void)
{
    void *lib = dlopen("libpipewire-0.3.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!lib)
        return;
#define RESOLVE(name) if (!(fn_##name = dlsym(lib, #name))) { dlclose(lib); return; }
    API(RESOLVE)
    fn_pw_init(NULL, NULL);
    available = 1;
}

// The non-RT process callback and writer share the thread-loop lock.
enum { CAPACITY = 4800, STRIDE = 2 * sizeof(float) };

struct output {
    struct pw_thread_loop *loop;
    struct pw_stream *stream;
    float ring[CAPACITY][2];
    unsigned front;
    unsigned count;
    int started;
};

static void process(void *data)
{
    struct output *out = data;
    struct pw_buffer *buf = fn_pw_stream_dequeue_buffer(out->stream);
    if (!buf)
        return;

    struct spa_data *dst = &buf->buffer->datas[0];
    unsigned frames = dst->maxsize / STRIDE;
    if (buf->requested && buf->requested < frames)
        frames = buf->requested;
    if (!dst->data)
        frames = 0;

    if (frames) {
        unsigned ready = SPA_MIN(frames, out->count);
        unsigned first = SPA_MIN(ready, CAPACITY - out->front);
        char *samples = dst->data;

        memcpy(samples, out->ring + out->front, first * STRIDE);
        memcpy(samples + first * STRIDE, out->ring, (ready - first) * STRIDE);
        memset(samples + ready * STRIDE, 0, (frames - ready) * STRIDE);

        out->front = (out->front + ready) % CAPACITY;
        out->count -= ready;
    }

    dst->chunk->offset = 0;
    dst->chunk->stride = STRIDE;
    dst->chunk->size = frames * STRIDE;
    buf->size = frames;
    fn_pw_stream_queue_buffer(out->stream, buf);
}

void mago_audio_close(struct output *out)
{
    if (out->started)
        fn_pw_thread_loop_stop(out->loop);
    if (out->stream)
        fn_pw_stream_destroy(out->stream);
    if (out->loop)
        fn_pw_thread_loop_destroy(out->loop);
    free(out);
}

static bool start_stream(struct output *out)
{
    out->loop = fn_pw_thread_loop_new("mago-audio", NULL);
    if (!out->loop)
        return false;

    static const struct pw_stream_events events = {
        PW_VERSION_STREAM_EVENTS,
        .process = process,
    };
    struct pw_properties *props = fn_pw_properties_new(
        PW_KEY_MEDIA_TYPE, "Audio", PW_KEY_MEDIA_CATEGORY, "Playback",
        PW_KEY_MEDIA_ROLE, "Multimedia", NULL);
    struct pw_loop *loop = fn_pw_thread_loop_get_loop(out->loop);
    out->stream = fn_pw_stream_new_simple(loop, "mago", props, &events, out);
    if (!out->stream)
        return false;

    uint8_t storage[1024];
    struct spa_pod_builder builder = SPA_POD_BUILDER_INIT(storage, sizeof(storage));
    struct spa_audio_info_raw info = {
        .format = SPA_AUDIO_FORMAT_F32_LE,
        .rate = 48000,
        .channels = 2,
        .position = { SPA_AUDIO_CHANNEL_FL, SPA_AUDIO_CHANNEL_FR },
    };
    const struct spa_pod *format = spa_format_audio_raw_build(&builder, SPA_PARAM_EnumFormat, &info);
    if (!format)
        return false;

    enum pw_stream_flags flags = PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS;
    if (fn_pw_stream_connect(out->stream, PW_DIRECTION_OUTPUT, PW_ID_ANY, flags, &format, 1) < 0)
        return false;

    return fn_pw_thread_loop_start(out->loop) >= 0;
}

struct output *mago_audio_open(void)
{
    pthread_once(&once, load);
    if (!available)
        return NULL;

    struct output *out = calloc(1, sizeof(*out));
    if (!out)
        return NULL;

    out->started = start_stream(out);
    if (!out->started) {
        mago_audio_close(out);
        return NULL;
    }

    return out;
}

int mago_audio_write(struct output *out, const float *samples, unsigned frames)
{
    fn_pw_thread_loop_lock(out->loop);
    enum pw_stream_state state = fn_pw_stream_get_state(out->stream, NULL);
    int result = 0;

    if (state == PW_STREAM_STATE_STREAMING) {
        unsigned accepted = SPA_MIN(frames, CAPACITY - out->count);
        unsigned back = (out->front + out->count) % CAPACITY;
        unsigned first = SPA_MIN(accepted, CAPACITY - back);

        memcpy(out->ring + back, samples, first * STRIDE);
        memcpy(out->ring, samples + first * 2, (accepted - first) * STRIDE);
        out->count += accepted;
        result = (int)accepted;
    } else if (state == PW_STREAM_STATE_ERROR || state == PW_STREAM_STATE_UNCONNECTED) {
        result = -1;
    }

    fn_pw_thread_loop_unlock(out->loop);
    return result;
}
