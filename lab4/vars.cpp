// vars.cpp - часто используемые переменные/константы и функции для работы с байтами
#include "crypto.h"
#include <cstdio>

Bytes cat(const Bytes& a, const Bytes& b) {
    Bytes r(a);
    r.insert(r.end(), b.begin(), b.end());
    return r;
}
Bytes cat(const Bytes& a, const Bytes& b, const Bytes& c) { return cat(cat(a, b), c); }
Bytes cat(const Bytes& a, const Bytes& b, const Bytes& c, const Bytes& d) { return cat(cat(a, b, c), d); }
Bytes cat(const Bytes& a, const Bytes& b, const Bytes& c, const Bytes& d, const Bytes& e) {
    return cat(cat(a, b, c, d), e);
}

Bytes str2b(const std::string& s) { return Bytes(s.begin(), s.end()); }

Bytes slice(const Bytes& a, size_t from, size_t len) {
    return Bytes(a.begin() + from, a.begin() + from + len);
}

Bytes u8b(uint8_t x) { return Bytes(1, x); }
Bytes u16be(uint16_t x) { return Bytes{(uint8_t)(x >> 8), (uint8_t)x}; }
Bytes u32be(uint32_t x) {
    return Bytes{(uint8_t)(x >> 24), (uint8_t)(x >> 16), (uint8_t)(x >> 8), (uint8_t)x};
}

std::string hex(const Bytes& a) {
    static const char* d = "0123456789ABCDEF";
    std::string s;
    for (size_t i = 0; i < a.size(); i++) {
        s += d[a[i] >> 4];
        s += d[a[i] & 15];
    }
    return s;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes unhex(const std::string& s) {
    Bytes r;
    int hi = -1;
    for (size_t i = 0; i < s.size(); i++) {
        int v = hexval(s[i]);
        if (v < 0) continue;            // пропускаем пробелы и переводы строк
        if (hi < 0) hi = v;
        else { r.push_back((uint8_t)(hi * 16 + v)); hi = -1; }
    }
    return r;
}

void print_hex(const char* label, const Bytes& b) {
    printf("%s: %s\n", label, hex(b).c_str());
}

void print_hash(const char* label, const Bytes& b) {
    printf("%s: %zu B sha3-256: %s\n", label, b.size(), hex(sha3_256(b)).c_str());
}

// ---------- таблицы для NTT ----------
const int KEM_Q = 3329;
const int DSA_Q = 8380417;
int KEM_ZETA[128];
int KEM_GAMMA[128];
int DSA_ZETA[256];

static int bitrev(int x, int bits) {
    int r = 0;
    for (int i = 0; i < bits; i++) {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    return r;
}

static int pw(int64_t b, int e, int64_t q) {
    int64_t r = 1;
    b %= q;
    while (e > 0) {
        if (e & 1) r = r * b % q;
        b = b * b % q;
        e >>= 1;
    }
    return (int)r;
}

void init_tables() {
    for (int i = 0; i < 128; i++) {
        KEM_ZETA[i] = pw(17, bitrev(i, 7), KEM_Q);
        KEM_GAMMA[i] = pw(17, 2 * bitrev(i, 7) + 1, KEM_Q);
    }
    for (int i = 0; i < 256; i++)
        DSA_ZETA[i] = pw(1753, bitrev(i, 8), DSA_Q);
}
