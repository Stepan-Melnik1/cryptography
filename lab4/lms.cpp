// lms.cpp - LMS-SHAKE (M32, H5) + LM-OTS (N32, W8), RFC 8554 / NIST SP 800-208
#include "crypto.h"

static const int H = 5;                  // высота дерева
static const int LEAVES = 1 << H;        // 32 листа = 32 подписи
static const int P = 34;                 // число цепочек LM-OTS (32 байта + 2 байта контрольной суммы)
static const uint32_t LMS_TYPE = 0x0000000F;      // LMS_SHAKE_M32_H5
static const uint32_t OTS_TYPE = 0x0000000C;      // LMOTS_SHAKE_N32_W8

static Bytes Hf(const Bytes& x) { return shake256(x, 32); }

// один шаг цепочки: tmp = H(I || u32(q) || u16(i) || u8(j) || tmp)
static Bytes chain_step(const Bytes& I, uint32_t q, int i, int j, const Bytes& tmp) {
    return Hf(cat(I, u32be(q), u16be((uint16_t)i), u8b((uint8_t)j), tmp));
}

// цепочка от шага "from" до шага "to" (не включая to)
static Bytes lm_chain(const Bytes& I, uint32_t q, int i, Bytes tmp, int from, int to) {
    for (int j = from; j < to; j++) tmp = chain_step(I, q, i, j, tmp);
    return tmp;
}

static Bytes x_start(const Bytes& I, uint32_t q, int i, const Bytes& SEED) {
    return Hf(cat(I, u32be(q), u16be((uint16_t)i), u8b(0xFF), SEED));
}

static Bytes pubhash_from_y(const Bytes& I, uint32_t q, const std::vector<Bytes>& y) {
    Bytes data = cat(I, u32be(q), u16be(0x8080));
    for (int i = 0; i < P; i++) data = cat(data, y[i]);
    return Hf(data);
}

static Bytes lmots_pubhash(const Bytes& I, uint32_t q, const Bytes& SEED) {
    std::vector<Bytes> y(P);
    for (int i = 0; i < P; i++) y[i] = lm_chain(I, q, i, x_start(I, q, i, SEED), 0, 255);
    return pubhash_from_y(I, q, y);
}

static Bytes leaf_hash(const Bytes& I, uint32_t node, const Bytes& K) {
    return Hf(cat(I, u32be(node), u16be(0x8282), K));
}
static Bytes inner_hash(const Bytes& I, uint32_t node, const Bytes& l, const Bytes& r) {
    return Hf(cat(I, u32be(node), u16be(0x8383), l, r));
}

// Q || контрольная сумма: массив из 34 "цифр" по 8 бит
static Bytes make_Q(const Bytes& I, uint32_t q, const Bytes& C, const Bytes& M) {
    Bytes Q = Hf(cat(I, u32be(q), u16be(0x8181), cat(C, M)));
    int sum = 0;
    for (int i = 0; i < 32; i++) sum += 255 - Q[i];
    return cat(Q, u16be((uint16_t)sum));
}

LmsKey LMS_keygen(const Bytes& I, const Bytes& SEED) {
    LmsKey k;
    k.I = I;
    k.SEED = SEED;
    k.q = 0;
    k.T.assign(2 * LEAVES, Bytes());
    for (int q = 0; q < LEAVES; q++)
        k.T[LEAVES + q] = leaf_hash(I, LEAVES + q, lmots_pubhash(I, q, SEED));
    for (int r = LEAVES - 1; r >= 1; r--)
        k.T[r] = inner_hash(I, r, k.T[2 * r], k.T[2 * r + 1]);
    return k;
}

// открытый ключ: тип LMS || тип OTS || I || T[1]
Bytes LMS_pk(const LmsKey& k) {
    return cat(u32be(LMS_TYPE), u32be(OTS_TYPE), k.I, k.T[1]);
}

Bytes LMS_sign(LmsKey& k, const Bytes& M, const Bytes& C) {
    uint32_t q = k.q;
    Bytes Q = make_Q(k.I, q, C, M);
    Bytes sig = cat(u32be(q), u32be(OTS_TYPE), C);
    for (int i = 0; i < P; i++)
        sig = cat(sig, lm_chain(k.I, q, i, x_start(k.I, q, i, k.SEED), 0, Q[i]));
    sig = cat(sig, u32be(LMS_TYPE));
    uint32_t r = LEAVES + q;
    for (int i = 0; i < H; i++) {
        sig = cat(sig, k.T[r ^ 1]);         // сосед по пути наверх
        r >>= 1;
    }
    k.q = q + 1;                            // ключ OTS использован: обновляем состояние
    return sig;
}

bool LMS_verify(const Bytes& pk, const Bytes& M, const Bytes& sig) {
    if (pk.size() != 56 || sig.size() != 4 + 4 + 32 + P * 32 + 4 + H * 32) return false;
    Bytes I = slice(pk, 8, 16);
    Bytes root = slice(pk, 24, 32);

    uint32_t q = ((uint32_t)sig[0] << 24) | (sig[1] << 16) | (sig[2] << 8) | sig[3];
    if (q >= (uint32_t)LEAVES) return false;
    Bytes C = slice(sig, 8, 32);
    Bytes Q = make_Q(I, q, C, M);

    std::vector<Bytes> z(P);
    for (int i = 0; i < P; i++) {
        Bytes y = slice(sig, 40 + 32 * i, 32);
        z[i] = lm_chain(I, q, i, y, Q[i], 255);
    }
    Bytes node = leaf_hash(I, LEAVES + q, pubhash_from_y(I, q, z));

    size_t path = 40 + 32 * P + 4;
    uint32_t r = LEAVES + q;
    for (int i = 0; i < H; i++) {
        Bytes sib = slice(sig, path + 32 * i, 32);
        if (r & 1) node = inner_hash(I, r / 2, sib, node);
        else       node = inner_hash(I, r / 2, node, sib);
        r /= 2;
    }
    return node == root;
}
