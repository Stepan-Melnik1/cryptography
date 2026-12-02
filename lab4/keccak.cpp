// keccak.cpp - Keccak-f[1600], SHA3-256/512, SHAKE128/256
#include "crypto.h"

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static const int ROT[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                            27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int PI[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                           15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static uint64_t rotl(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }

static void keccak_f(uint64_t st[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t bc[5];
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = PI[i];
            uint64_t tmp = st[j];
            st[j] = rotl(t, ROT[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[round];
    }
}

// Поглощаем весь вход и добавляем дополнение (pad10*1 с доменным байтом dsbyte)
static void absorb_all(uint64_t st[25], const uint8_t* in, size_t inlen, size_t rate, uint8_t dsbyte) {
    for (int i = 0; i < 25; i++) st[i] = 0;
    uint8_t* sb = (uint8_t*)st;     // little-endian: байты состояния идут подряд
    while (inlen >= rate) {
        for (size_t i = 0; i < rate; i++) sb[i] ^= in[i];
        keccak_f(st);
        in += rate;
        inlen -= rate;
    }
    for (size_t i = 0; i < inlen; i++) sb[i] ^= in[i];
    sb[inlen] ^= dsbyte;
    sb[rate - 1] ^= 0x80;
    keccak_f(st);
}

void keccak(const uint8_t* in, size_t inlen, uint8_t* out, size_t outlen,
            size_t rate, uint8_t dsbyte) {
    uint64_t st[25];
    absorb_all(st, in, inlen, rate, dsbyte);
    uint8_t* sb = (uint8_t*)st;
    while (outlen > 0) {
        size_t n = outlen < rate ? outlen : rate;
        memcpy(out, sb, n);
        out += n;
        outlen -= n;
        if (outlen > 0) keccak_f(st);
    }
}

Bytes sha3_256(const Bytes& in) {
    Bytes out(32);
    keccak(in.data(), in.size(), out.data(), 32, 136, 0x06);
    return out;
}
Bytes sha3_512(const Bytes& in) {
    Bytes out(64);
    keccak(in.data(), in.size(), out.data(), 64, 72, 0x06);
    return out;
}
Bytes shake128(const Bytes& in, size_t outlen) {
    Bytes out(outlen);
    keccak(in.data(), in.size(), out.data(), outlen, 168, 0x1F);
    return out;
}
Bytes shake256(const Bytes& in, size_t outlen) {
    Bytes out(outlen);
    keccak(in.data(), in.size(), out.data(), outlen, 136, 0x1F);
    return out;
}

// ---------- Xof: поток с чтением порциями ----------
Xof::Xof(const Bytes& in, bool is128) {
    rate = is128 ? 168 : 136;
    absorb_all(st, in.data(), in.size(), rate, 0x1F);
    pos = 0;
}

void Xof::permute() { keccak_f(st); }

void Xof::squeeze(uint8_t* out, size_t n) {
    uint8_t* sb = (uint8_t*)st;
    for (size_t i = 0; i < n; i++) {
        if (pos == rate) {
            permute();
            pos = 0;
        }
        out[i] = sb[pos++];
    }
}

Bytes Xof::squeeze(size_t n) {
    Bytes r(n);
    squeeze(r.data(), n);
    return r;
}
