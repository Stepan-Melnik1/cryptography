// slh.cpp - SLH-DSA-SHAKE-128f (FIPS 205)
#include "crypto.h"

// параметры
static const int N = 16;
static const int HH = 66;        // полная высота гипердерева
static const int DD = 22;        // число слоёв
static const int HP = 3;         // высота дерева в слое (h')
static const int A = 6;          // высота дерева FORS
static const int KK = 33;        // число деревьев FORS
static const int W = 16;
static const int LEN1 = 32, LEN2 = 3, LEN = 35;

enum { WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6 };

// 32-байтовый адрес ADRS
struct Adrs {
    uint8_t b[32];
    Adrs() { memset(b, 0, 32); }
    void put32(int off, uint32_t v) {
        b[off] = (uint8_t)(v >> 24); b[off + 1] = (uint8_t)(v >> 16);
        b[off + 2] = (uint8_t)(v >> 8); b[off + 3] = (uint8_t)v;
    }
    uint32_t get32(int off) const {
        return ((uint32_t)b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3];
    }
    void setLayer(uint32_t v) { put32(0, v); }
    void setTree(uint64_t v) {                    // 12 байт, старшие 4 = 0
        put32(4, 0);
        put32(8, (uint32_t)(v >> 32));
        put32(12, (uint32_t)v);
    }
    void setTypeAndClear(uint32_t t) {
        put32(16, t);
        put32(20, 0); put32(24, 0); put32(28, 0);
    }
    void setKeyPair(uint32_t v) { put32(20, v); }
    uint32_t getKeyPair() const { return get32(20); }
    void setChain(uint32_t v) { put32(24, v); }
    void setTreeHeight(uint32_t v) { put32(24, v); }
    void setHash(uint32_t v) { put32(28, v); }
    void setTreeIndex(uint32_t v) { put32(28, v); }
    uint32_t getTreeIndex() const { return get32(28); }
    Bytes bytes() const { return Bytes(b, b + 32); }
};

// хэш-функции на основе SHAKE256
static Bytes F(const Bytes& pkseed, const Adrs& adrs, const Bytes& m) {
    return shake256(cat(pkseed, adrs.bytes(), m), N);
}
static Bytes Hh(const Bytes& pkseed, const Adrs& adrs, const Bytes& m) { return F(pkseed, adrs, m); }
static Bytes Tl(const Bytes& pkseed, const Adrs& adrs, const Bytes& m) { return F(pkseed, adrs, m); }
static Bytes PRF(const Bytes& pkseed, const Bytes& skseed, const Adrs& adrs) {
    return shake256(cat(pkseed, adrs.bytes(), skseed), N);
}

// base_2^b: разбор строки байтов на "цифры" по b бит (старшие биты первыми)
static std::vector<int> base_2b(const Bytes& X, int b, int outlen) {
    std::vector<int> out(outlen);
    size_t in = 0;
    int bits = 0;
    uint32_t total = 0;
    for (int i = 0; i < outlen; i++) {
        while (bits < b) {
            total = (total << 8) + X[in++];
            bits += 8;
        }
        bits -= b;
        out[i] = (total >> bits) & ((1 << b) - 1);
        total &= (1u << bits) - 1;
    }
    return out;
}

// ---------- WOTS+ ----------
Bytes wots_chain(const Bytes& X, int i, int s, const Bytes& pkseed, Adrs adrs) {
    Bytes tmp = X;
    for (int j = i; j < i + s; j++) {
        adrs.setHash(j);
        tmp = F(pkseed, adrs, tmp);
    }
    return tmp;
}

static Bytes wots_sk(const Bytes& skseed, const Bytes& pkseed, const Adrs& adrs, int i) {
    Adrs skadrs = adrs;
    skadrs.setTypeAndClear(WOTS_PRF);
    skadrs.setKeyPair(adrs.getKeyPair());
    skadrs.setChain(i);
    return PRF(pkseed, skseed, skadrs);
}

static Bytes wots_compress(const Bytes& pkseed, const Adrs& adrs, const std::vector<Bytes>& tmp) {
    Adrs wpk = adrs;
    wpk.setTypeAndClear(WOTS_PK);
    wpk.setKeyPair(adrs.getKeyPair());
    Bytes all;
    for (size_t i = 0; i < tmp.size(); i++) all = cat(all, tmp[i]);
    return Tl(pkseed, wpk, all);
}

static Bytes wots_pkgen(const Bytes& skseed, const Bytes& pkseed, Adrs adrs) {
    std::vector<Bytes> tmp(LEN);
    for (int i = 0; i < LEN; i++) {
        Bytes sk = wots_sk(skseed, pkseed, adrs, i);
        adrs.setChain(i);
        tmp[i] = wots_chain(sk, 0, W - 1, pkseed, adrs);
    }
    return wots_compress(pkseed, adrs, tmp);
}

// сообщение -> 35 "цифр" по 4 бита (32 цифры хэша + 3 цифры контрольной суммы)
static std::vector<int> wots_digits(const Bytes& M) {
    std::vector<int> msg = base_2b(M, 4, LEN1);
    int csum = 0;
    for (int i = 0; i < LEN1; i++) csum += W - 1 - msg[i];
    csum <<= 4;
    Bytes cb = u16be((uint16_t)csum);
    std::vector<int> c = base_2b(cb, 4, LEN2);
    msg.insert(msg.end(), c.begin(), c.end());
    return msg;
}

static Bytes wots_sign(const Bytes& M, const Bytes& skseed, const Bytes& pkseed, Adrs adrs) {
    std::vector<int> msg = wots_digits(M);
    Bytes sig;
    for (int i = 0; i < LEN; i++) {
        Bytes sk = wots_sk(skseed, pkseed, adrs, i);
        adrs.setChain(i);
        sig = cat(sig, wots_chain(sk, 0, msg[i], pkseed, adrs));
    }
    return sig;
}

static Bytes wots_pk_from_sig(const Bytes& sig, const Bytes& M, const Bytes& pkseed, Adrs adrs) {
    std::vector<int> msg = wots_digits(M);
    std::vector<Bytes> tmp(LEN);
    for (int i = 0; i < LEN; i++) {
        adrs.setChain(i);
        tmp[i] = wots_chain(slice(sig, N * i, N), msg[i], W - 1 - msg[i], pkseed, adrs);
    }
    return wots_compress(pkseed, adrs, tmp);
}

// ---------- XMSS ----------
static Bytes xmss_node(const Bytes& skseed, int i, int z, const Bytes& pkseed, Adrs adrs) {
    if (z == 0) {
        adrs.setTypeAndClear(WOTS_HASH);
        adrs.setKeyPair(i);
        return wots_pkgen(skseed, pkseed, adrs);
    }
    Bytes l = xmss_node(skseed, 2 * i, z - 1, pkseed, adrs);
    Bytes r = xmss_node(skseed, 2 * i + 1, z - 1, pkseed, adrs);
    adrs.setTypeAndClear(TREE);
    adrs.setTreeHeight(z);
    adrs.setTreeIndex(i);
    return Hh(pkseed, adrs, cat(l, r));
}

static Bytes xmss_sign(const Bytes& M, const Bytes& skseed, int idx, const Bytes& pkseed, Adrs adrs) {
    Bytes auth;
    for (int j = 0; j < HP; j++) {
        int k = (idx >> j) ^ 1;
        auth = cat(auth, xmss_node(skseed, k, j, pkseed, adrs));
    }
    adrs.setTypeAndClear(WOTS_HASH);
    adrs.setKeyPair(idx);
    return cat(wots_sign(M, skseed, pkseed, adrs), auth);
}

static Bytes xmss_pk_from_sig(int idx, const Bytes& sigx, const Bytes& M, const Bytes& pkseed, Adrs adrs) {
    adrs.setTypeAndClear(WOTS_HASH);
    adrs.setKeyPair(idx);
    Bytes wsig = slice(sigx, 0, LEN * N);
    Bytes node = wots_pk_from_sig(wsig, M, pkseed, adrs);
    adrs.setTypeAndClear(TREE);
    adrs.setTreeIndex(idx);
    for (int k = 0; k < HP; k++) {
        Bytes auth = slice(sigx, LEN * N + k * N, N);
        adrs.setTreeHeight(k + 1);
        if (((idx >> k) & 1) == 0) {
            adrs.setTreeIndex(adrs.getTreeIndex() / 2);
            node = Hh(pkseed, adrs, cat(node, auth));
        } else {
            adrs.setTreeIndex((adrs.getTreeIndex() - 1) / 2);
            node = Hh(pkseed, adrs, cat(auth, node));
        }
    }
    return node;
}

// ---------- гипердерево ----------
static const size_t XMSS_SIG = (LEN + HP) * N;      // 608 байт

static Bytes ht_sign(const Bytes& M, const Bytes& skseed, const Bytes& pkseed, uint64_t idx_tree, int idx_leaf) {
    Adrs adrs;
    adrs.setTree(idx_tree);
    Bytes sig = xmss_sign(M, skseed, idx_leaf, pkseed, adrs);
    Bytes all = sig;
    Bytes root = xmss_pk_from_sig(idx_leaf, sig, M, pkseed, adrs);
    for (int j = 1; j < DD; j++) {
        idx_leaf = (int)(idx_tree & ((1 << HP) - 1));
        idx_tree >>= HP;
        adrs.setLayer(j);
        adrs.setTree(idx_tree);
        sig = xmss_sign(root, skseed, idx_leaf, pkseed, adrs);
        all = cat(all, sig);
        if (j < DD - 1) root = xmss_pk_from_sig(idx_leaf, sig, root, pkseed, adrs);
    }
    return all;
}

static bool ht_verify(const Bytes& M, const Bytes& sig, const Bytes& pkseed, uint64_t idx_tree, int idx_leaf,
                      const Bytes& pkroot) {
    Adrs adrs;
    adrs.setTree(idx_tree);
    Bytes node = xmss_pk_from_sig(idx_leaf, slice(sig, 0, XMSS_SIG), M, pkseed, adrs);
    for (int j = 1; j < DD; j++) {
        idx_leaf = (int)(idx_tree & ((1 << HP) - 1));
        idx_tree >>= HP;
        adrs.setLayer(j);
        adrs.setTree(idx_tree);
        node = xmss_pk_from_sig(idx_leaf, slice(sig, j * XMSS_SIG, XMSS_SIG), node, pkseed, adrs);
    }
    return node == pkroot;
}

// ---------- FORS ----------
static Bytes fors_sk_gen(const Bytes& skseed, const Bytes& pkseed, const Adrs& adrs, int idx) {
    Adrs skadrs = adrs;
    skadrs.setTypeAndClear(FORS_PRF);
    skadrs.setKeyPair(adrs.getKeyPair());
    skadrs.setTreeHeight(0);
    skadrs.setTreeIndex(idx);
    return PRF(pkseed, skseed, skadrs);
}

static Bytes fors_node(const Bytes& skseed, int i, int z, const Bytes& pkseed, Adrs adrs) {
    if (z == 0) {
        Bytes sk = fors_sk_gen(skseed, pkseed, adrs, i);
        adrs.setTreeHeight(0);
        adrs.setTreeIndex(i);
        return F(pkseed, adrs, sk);
    }
    Bytes l = fors_node(skseed, 2 * i, z - 1, pkseed, adrs);
    Bytes r = fors_node(skseed, 2 * i + 1, z - 1, pkseed, adrs);
    adrs.setTreeHeight(z);
    adrs.setTreeIndex(i);
    return Hh(pkseed, adrs, cat(l, r));
}

static Bytes fors_sign(const Bytes& md, const Bytes& skseed, const Bytes& pkseed, const Adrs& adrs) {
    std::vector<int> ind = base_2b(md, A, KK);
    Bytes sig;
    for (int i = 0; i < KK; i++) {
        sig = cat(sig, fors_sk_gen(skseed, pkseed, adrs, (i << A) + ind[i]));
        for (int j = 0; j < A; j++) {
            int s = (ind[i] >> j) ^ 1;
            sig = cat(sig, fors_node(skseed, (i << (A - j)) + s, j, pkseed, adrs));
        }
    }
    return sig;
}

static Bytes fors_pk_from_sig(const Bytes& sig, const Bytes& md, const Bytes& pkseed, Adrs adrs) {
    std::vector<int> ind = base_2b(md, A, KK);
    Bytes roots;
    for (int i = 0; i < KK; i++) {
        size_t base = (size_t)i * (A + 1) * N;
        Bytes sk = slice(sig, base, N);
        adrs.setTreeHeight(0);
        adrs.setTreeIndex((i << A) + ind[i]);
        Bytes node = F(pkseed, adrs, sk);
        for (int j = 0; j < A; j++) {
            Bytes auth = slice(sig, base + N + j * N, N);
            adrs.setTreeHeight(j + 1);
            if (((ind[i] >> j) & 1) == 0) {
                adrs.setTreeIndex(adrs.getTreeIndex() / 2);
                node = Hh(pkseed, adrs, cat(node, auth));
            } else {
                adrs.setTreeIndex((adrs.getTreeIndex() - 1) / 2);
                node = Hh(pkseed, adrs, cat(auth, node));
            }
        }
        roots = cat(roots, node);
    }
    Adrs fpk = adrs;
    fpk.setTypeAndClear(FORS_ROOTS);
    fpk.setKeyPair(adrs.getKeyPair());
    return Tl(pkseed, fpk, roots);
}

// ---------- SLH-DSA ----------
SlhKeys SLH_keygen(const Bytes& sk_seed, const Bytes& sk_prf, const Bytes& pk_seed) {
    Adrs adrs;
    adrs.setLayer(DD - 1);
    SlhKeys k;
    k.sk_seed = sk_seed;
    k.sk_prf = sk_prf;
    k.pk_seed = pk_seed;
    k.pk_root = xmss_node(sk_seed, 0, HP, pk_seed, adrs);
    return k;
}

// разбор дайджеста: md (25 байт), idx_tree (8 байт, mod 2^63), idx_leaf (1 байт, mod 8)
static void split_digest(const Bytes& dig, Bytes& md, uint64_t& idx_tree, int& idx_leaf) {
    md = slice(dig, 0, 25);
    uint64_t t = 0;
    for (int i = 25; i < 33; i++) t = (t << 8) | dig[i];
    idx_tree = t & ((1ULL << 63) - 1);
    idx_leaf = dig[33] % 8;
}

Bytes SLH_sign(const SlhKeys& sk, const Bytes& M, const Bytes& opt_rand) {
    Bytes Mp = cat(u8b(0), u8b(0), M);       // префикс: чистая подпись, пустой контекст
    Bytes R = shake256(cat(sk.sk_prf, opt_rand, Mp), N);
    Bytes dig = shake256(cat(R, sk.pk_seed, sk.pk_root, Mp), 34);
    Bytes md;
    uint64_t idx_tree;
    int idx_leaf;
    split_digest(dig, md, idx_tree, idx_leaf);

    Adrs adrs;
    adrs.setTree(idx_tree);
    adrs.setTypeAndClear(FORS_TREE);
    adrs.setKeyPair(idx_leaf);
    Bytes sig_fors = fors_sign(md, sk.sk_seed, sk.pk_seed, adrs);
    Bytes pk_fors = fors_pk_from_sig(sig_fors, md, sk.pk_seed, adrs);
    Bytes sig_ht = ht_sign(pk_fors, sk.sk_seed, sk.pk_seed, idx_tree, idx_leaf);
    return cat(R, sig_fors, sig_ht);
}

bool SLH_verify(const SlhKeys& pk, const Bytes& M, const Bytes& sig) {
    size_t fors_len = (size_t)KK * (A + 1) * N;
    if (sig.size() != N + fors_len + DD * XMSS_SIG) return false;
    Bytes R = slice(sig, 0, N);
    Bytes sig_fors = slice(sig, N, fors_len);
    Bytes sig_ht = slice(sig, N + fors_len, DD * XMSS_SIG);

    Bytes Mp = cat(u8b(0), u8b(0), M);
    Bytes dig = shake256(cat(R, pk.pk_seed, pk.pk_root, Mp), 34);
    Bytes md;
    uint64_t idx_tree;
    int idx_leaf;
    split_digest(dig, md, idx_tree, idx_leaf);

    Adrs adrs;
    adrs.setTree(idx_tree);
    adrs.setTypeAndClear(FORS_TREE);
    adrs.setKeyPair(idx_leaf);
    Bytes pk_fors = fors_pk_from_sig(sig_fors, md, pk.pk_seed, adrs);
    return ht_verify(pk_fors, sig_ht, pk.pk_seed, idx_tree, idx_leaf, pk.pk_root);
}
