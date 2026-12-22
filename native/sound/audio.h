#pragma once

// Called only by the playback thread. Frames are interleaved stereo floats
// at 48 kHz. A write accepts up to frames, returns zero when full, or -1 on
// device loss. No function keeps the caller's sample pointer.
struct output;
struct output *mago_audio_open(void);
int mago_audio_write(struct output *out, const float *samples, unsigned frames);
void mago_audio_close(struct output *out);
