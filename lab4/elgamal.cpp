// elgamal.cpp - мультипликативно-омоморфный ElGamal над Z_p, p = 2^31 - 1
#include "crypto.h"

const uint64_t EG_P = 2147483647ULL;
const uint64_t EG_G = 7;

// Для p < 2^31 произведение двух остатков помещается в 64 бита
uint64_t modpow(uint64_t b, uint64_t e, uint64_t p) {
    uint64_t r = 1;
    b %= p;
    while (e > 0) {
        if (e & 1) r = r * b % p;
        b = b * b % p;
        e >>= 1;
    }
    return r;
}

uint64_t modinv(uint64_t a, uint64_t p) { return modpow(a, p - 2, p); }

EgKey EG_keygen(uint64_t u) {
    EgKey k;
    k.x = 2 + u % (EG_P - 3);
    k.h = modpow(EG_G, k.x, EG_P);
    return k;
}

EgCipher EG_encrypt(const EgKey& key, uint64_t m, uint64_t k) {
    EgCipher c;
    c.c1 = modpow(EG_G, k, EG_P);
    c.c2 = m * modpow(key.h, k, EG_P) % EG_P;
    return c;
}

uint64_t EG_decrypt(const EgKey& key, const EgCipher& c) {
    uint64_t s = modpow(c.c1, key.x, EG_P);
    return c.c2 * modinv(s, EG_P) % EG_P;
}

EgCipher EG_mul(const EgCipher& a, const EgCipher& b) {
    EgCipher r;
    r.c1 = a.c1 * b.c1 % EG_P;
    r.c2 = a.c2 * b.c2 % EG_P;
    return r;
}
