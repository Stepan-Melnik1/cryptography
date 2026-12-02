// drbg.cpp - детерминированный генератор из пароля и схема seal
#include "crypto.h"

// поток = SHAKE256(метка || 0x00 || пароль)
static Bytes drbg_input(const std::string& label, const std::string& password) {
    return cat(str2b(label), u8b(0x00), str2b(password));
}

Drbg::Drbg(const std::string& label, const std::string& password)
    : xof(drbg_input(label, password), false) {}

Bytes Drbg::take(size_t n) { return xof.squeeze(n); }

uint64_t Drbg::take_u64() {
    Bytes b = xof.squeeze(8);
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    return v;
}

// seal(K, M): ks = SHAKE256("LAB4-STREAM" || K); C = M xor ks;
// tag = первые 16 байт SHA3-256("LAB4-MAC" || K || C); enc = C || tag
Bytes seal(const Bytes& K, const Bytes& M) {
    Bytes ks = shake256(cat(str2b("LAB4-STREAM"), K), M.size());
    Bytes C(M.size());
    for (size_t i = 0; i < M.size(); i++) C[i] = M[i] ^ ks[i];
    Bytes tag = slice(sha3_256(cat(str2b("LAB4-MAC"), K, C)), 0, 16);
    return cat(C, tag);
}

bool unseal(const Bytes& K, const Bytes& enc, Bytes& M) {
    if (enc.size() < 16) return false;
    size_t n = enc.size() - 16;
    Bytes C = slice(enc, 0, n);
    Bytes tag = slice(enc, n, 16);
    Bytes want = slice(sha3_256(cat(str2b("LAB4-MAC"), K, C)), 0, 16);
    if (tag != want) return false;
    Bytes ks = shake256(cat(str2b("LAB4-STREAM"), K), n);
    M.assign(n, 0);
    for (size_t i = 0; i < n; i++) M[i] = C[i] ^ ks[i];
    return true;
}
