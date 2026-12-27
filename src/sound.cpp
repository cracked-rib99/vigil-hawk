#include "sound.h"
#include <windows.h>
#include <mmsystem.h>
#include <algorithm>
#include <cmath>
#include <vector>

struct Note { float start, freq, len, vol; };
static std::vector<char> render(float secs, const std::vector<Note>& notes, float attack) {
    const int R = 44100;
    std::vector<float> m((size_t)(secs * R));
    for (auto& n : notes) for (size_t i = (size_t)(n.start * R); i < m.size(); i++) {
        float t = (float)i / R - n.start, w = 6.2831853f * n.freq * t;
        float env = std::min(1.f, t / attack) * std::exp(-t / n.len);
        m[i] += n.vol * env * (std::sin(w) + .35f * std::sin(2.003f * w) * std::exp(-t * 6) + .2f * std::sin(.501f * w));
    }
    // A few echoes give the roomy sound
    for (auto [d, g] : {std::pair{.061f, .35f}, {.097f, .3f}, {.143f, .25f}}) for (size_t k = (size_t)(d * R), i = k; i < m.size(); i++) m[i] += m[i - k] * g;
    std::vector<char> o(44 + m.size() * 2);
    DWORD data = (DWORD)m.size() * 2;
    struct { char a[4]; DWORD s; char b[8]; DWORD f; WORD tag, ch; DWORD r, br; WORD al, bits; char c[4]; DWORD n; } h =
        {{'R','I','F','F'}, 36 + data, {'W','A','V','E','f','m','t',' '}, 16, 1, 1, R, R * 2, 2, 16, {'d','a','t','a'}, data};
    static_assert(sizeof h == 44);
    memcpy(o.data(), &h, 44);
    short* p = (short*)(o.data() + 44);
    for (size_t i = 0; i < m.size(); i++) {
        float tail = std::min(1.f, (m.size() - i) / (R * .08f));
        p[i] = (short)(std::tanh(m[i]) * tail * 26000);
    }
    return o;
}
void playSound(Sfx s) {
    static const std::vector<char> w[] = {
        render(.30f, {{0, 1320, .035f, .16f}}, .002f),
        render(.70f, {{0, 880, .10f, .18f}, {.05f, 1318.5f, .16f, .18f}}, .003f),
        render(.50f, {{0, 660, .07f, .18f}, {.05f, 440, .10f, .18f}}, .003f),
        render(1.6f, {{0, 233, .30f, .3f}, {0, 247, .30f, .25f}, {.35f, 185, .5f, .3f}, {.35f, 196, .5f, .25f}}, .01f),
        render(1.8f, {{0, 587.3f, .4f, .14f}, {.09f, 880, .4f, .14f}, {.18f, 1174.7f, .6f, .14f}}, .004f),
        render(4.5f, {{0, 73.4f, 2.5f, .30f}, {.2f, 110, 2.2f, .20f}, {.7f, 220, 1.8f, .09f}, {1.1f, 329.6f, 1.6f, .07f}, {2.3f, 880, .7f, .06f}, {2.5f, 1318.5f, .8f, .05f}}, .5f),
    };
    PlaySoundW((LPCWSTR)w[(int)s].data(), nullptr, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
}
