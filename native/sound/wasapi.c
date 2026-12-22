#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include "audio.h"

struct output {
    IAudioClient *client;
    IAudioRenderClient *render;
    UINT32 capacity;
    BOOL started;
};

void mago_audio_close(struct output *out)
{
    if (out->started)
        IAudioClient_Stop(out->client);
    if (out->render)
        IAudioRenderClient_Release(out->render);
    if (out->client)
        IAudioClient_Release(out->client);
    free(out);
    CoUninitialize();
}

static HRESULT setup_client(struct output *out)
{
    IMMDeviceEnumerator *devices = NULL;
    IMMDevice *endpoint = NULL;
    HRESULT result = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_INPROC_SERVER, &IID_IMMDeviceEnumerator, (void **)&devices);
    if (FAILED(result))
        return result;

    result = IMMDeviceEnumerator_GetDefaultAudioEndpoint(devices, eRender, eMultimedia, &endpoint);
    IMMDeviceEnumerator_Release(devices);
    if (FAILED(result))
        return result;

    result = IMMDevice_Activate(endpoint, &IID_IAudioClient, CLSCTX_INPROC_SERVER, NULL, (void **)&out->client);
    IMMDevice_Release(endpoint);
    if (FAILED(result))
        return result;

    // Let the shared engine convert to the endpoint's mix format. Keep up
    // to 100 ms of space for Tahoe's 4096-frame writes and scheduling jitter.
    WAVEFORMATEX format = {WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0};
    DWORD flags = AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
    result = IAudioClient_Initialize(out->client, AUDCLNT_SHAREMODE_SHARED, flags, 1000000, 0, &format, NULL);
    if (FAILED(result))
        return result;

    result = IAudioClient_GetBufferSize(out->client, &out->capacity);
    if (FAILED(result))
        return result;

    return IAudioClient_GetService(out->client, &IID_IAudioRenderClient, (void **)&out->render);
}

struct output *mago_audio_open(void)
{
    struct output *out = calloc(1, sizeof(*out));
    if (!out)
        return NULL;

    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        free(out);
        return NULL;
    }

    if (FAILED(setup_client(out))) {
        mago_audio_close(out);
        return NULL;
    }

    return out;
}

int mago_audio_write(struct output *out, const float *samples, unsigned frames)
{
    UINT32 padding;
    if (FAILED(IAudioClient_GetCurrentPadding(out->client, &padding)) || padding > out->capacity)
        return -1;

    if (frames > out->capacity - padding)
        frames = out->capacity - padding;
    if (!frames)
        return 0;

    BYTE *data;
    if (FAILED(IAudioRenderClient_GetBuffer(out->render, frames, &data)))
        return -1;
    memcpy(data, samples, frames * 2 * sizeof(float));
    if (FAILED(IAudioRenderClient_ReleaseBuffer(out->render, frames, 0)))
        return -1;

    if (!out->started) {
        if (FAILED(IAudioClient_Start(out->client)))
            return -1;
        out->started = TRUE;
    }
    return (int)frames;
}
