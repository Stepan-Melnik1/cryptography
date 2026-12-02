// mldsa.cpp - ML-DSA-44 (FIPS 204)
#include "crypto.h"
#include <array>

// параметры ML-DSA-44
static const int K = 4, L = 4;
static const int D = 13;
static const int TAU = 39;
static const int ETA = 2;
static const int GAMMA1 = 1 << 17;
static const int GAMMA2 = 95232;          // (q-1)/88
static const int BETA = TAU * ETA;        // 78
static const int OMEGA = 80;

typedef std::array<int, 256> Poly;        // коэффициенты в [0, q)

static int modq(int64_t x) {
    int r = (int)(x % DSA_Q);
    return r < 0 ? r + DSA_Q : r;
}
static int cen(int x) { return x > DSA_Q / 2 ? x - DSA_Q : x; }    // центрированный представитель

// ---------- NTT (алгоритмы 41, 42) ----------
static void ntt(Poly& w) {
    int m = 0;
    for (int len = 128; len >= 1; len /= 2) {
        for (int start = 0; start < 256; start += 2 * len) {
            int z = DSA_ZETA[++m];
            for (int j = start; j < start + len; j++) {
                int t = modq((int64_t)z * w[j + len]);
                w[j + len] = modq(w[j] - t);
                w[j] = modq(w[j] + t);
            }
        }
    }
}

static void invntt(Poly& w) {
    int m = 256;
    for (int len = 1; len < 256; len *= 2) {
        for (int start = 0; start < 256; start += 2 * len) {
            int z = modq(-(int64_t)DSA_ZETA[--m]);
            for (int j = start; j < start + len; j++) {
                int t = w[j];
                w[j] = modq(t + w[j + len]);
                w[j + len] = modq((int64_t)z * (t - w[j + len]));
            }
        }
    }
    for (int j = 0; j < 256; j++) w[j] = modq((int64_t)w[j] * 8347681);   // 256^-1 mod q
}

static Poly pmul(const Poly& a, const Poly& b) {
    Poly r;
    for (int i = 0; i < 256; i++) r[i] = modq((int64_t)a[i] * b[i]);
    return r;
}
static Poly padd(const Poly& a, const Poly& b) {
    Poly r;
    for (int i = 0; i < 256; i++) r[i] = modq(a[i] + b[i]);
    return r;
}
static Poly psub(const Poly& a, const Poly& b) {
    Poly r;
    for (int i = 0; i < 256; i++) r[i] = modq(a[i] - b[i]);
    return r;
}

// ---------- упаковка битов ----------
// пишет n значений по "bits" бит каждое (little-endian), значения должны быть в [0, 2^bits)
static Bytes pack_bits(const Poly& v, int bits) {
    Bytes out(32 * bits, 0);
    int bit = 0;
    for (int i = 0; i < 256; i++)
        for (int j = 0; j < bits; j++, bit++)
            if ((v[i] >> j) & 1) out[bit / 8] |= (uint8_t)(1 << (bit % 8));
    return out;
}

static Poly unpack_bits(const Bytes& in, size_t off, int bits) {
    Poly v;
    int bit = 0;
    for (int i = 0; i < 256; i++) {
        int x = 0;
        for (int j = 0; j < bits; j++, bit++)
            x |= ((in[off + bit / 8] >> (bit % 8)) & 1) << j;
        v[i] = x;
    }
    return v;
}

// BitPack(w, a, b): коэффициент w хранится как b - w
static Bytes bitpack(const Poly& w, int b, int bits) {
    Poly t;
    for (int i = 0; i < 256; i++) t[i] = b - cen(w[i]);
    return pack_bits(t, bits);
}
static Poly bitunpack(const Bytes& in, size_t off, int b, int bits) {
    Poly t = unpack_bits(in, off, bits), w;
    for (int i = 0; i < 256; i++) w[i] = modq(b - t[i]);
    return w;
}

// ---------- выборки ----------
static Poly rej_ntt_poly(const Bytes& seed) {
    Xof xof(seed, true);
    Poly a;
    int j = 0;
    while (j < 256) {
        Bytes c = xof.squeeze(3);
        int z = ((c[2] & 0x7F) << 16) | (c[1] << 8) | c[0];
        if (z < DSA_Q) a[j++] = z;
    }
    return a;
}

static bool half_byte(int b, int& out) {
    if (b < 15) { out = 2 - (b % 5); return true; }
    return false;
}

static Poly rej_bounded_poly(const Bytes& seed) {
    Xof xof(seed, false);
    Poly a;
    int j = 0;
    while (j < 256) {
        int z = xof.squeeze(1)[0];
        int c0, c1;
        if (half_byte(z & 15, c0)) a[j++] = modq(c0);
        if (half_byte(z >> 4, c1) && j < 256) a[j++] = modq(c1);
    }
    return a;
}

typedef std::array<std::array<Poly, L>, K> Matrix;

static Matrix expand_a(const Bytes& rho) {
    Matrix A;
    for (int r = 0; r < K; r++)
        for (int s = 0; s < L; s++)
            A[r][s] = rej_ntt_poly(cat(rho, u8b((uint8_t)s), u8b((uint8_t)r)));
    return A;
}

static Bytes le16(int x) { return Bytes{(uint8_t)(x & 255), (uint8_t)(x >> 8)}; }

static Poly expand_mask_poly(const Bytes& rho2, int idx) {
    Bytes v = shake256(cat(rho2, le16(idx)), 32 * 18);
    return bitunpack(v, 0, GAMMA1, 18);
}

static Poly sample_in_ball(const Bytes& seed) {
    Xof xof(seed, false);
    Bytes s = xof.squeeze(8);
    uint64_t h = 0;
    for (int i = 7; i >= 0; i--) h = (h << 8) | s[i];
    Poly c{};
    for (int i = 256 - TAU; i < 256; i++) {
        int j = xof.squeeze(1)[0];
        while (j > i) j = xof.squeeze(1)[0];
        c[i] = c[j];
        c[j] = (h & 1) ? DSA_Q - 1 : 1;
        h >>= 1;
    }
    return c;
}

// ---------- округление ----------
static void power2round(int r, int& r1, int& r0) {
    int m = r % (1 << D);
    if (m > (1 << (D - 1))) m -= (1 << D);
    r0 = m;
    r1 = (r - m) >> D;
}

static void decompose(int r, int& r1, int& r0) {
    int alpha = 2 * GAMMA2;
    int m = r % alpha;
    if (m > alpha / 2) m -= alpha;
    if (r - m == DSA_Q - 1) { r1 = 0; r0 = m - 1; }
    else { r1 = (r - m) / alpha; r0 = m; }
}

static int highbits(int r) { int a, b; decompose(r, a, b); return a; }
static int lowbits(int r) { int a, b; decompose(r, a, b); return b; }

static int use_hint(int h, int r) {
    int r1, r0;
    decompose(r, r1, r0);
    int m = (DSA_Q - 1) / (2 * GAMMA2);       // 44
    if (h == 0) return r1;
    if (r0 > 0) return (r1 + 1) % m;
    return (r1 - 1 + m) % m;
}

static int inf_norm(const Poly& p) {
    int m = 0;
    for (int i = 0; i < 256; i++) {
        int a = cen(p[i]);
        if (a < 0) a = -a;
        if (a > m) m = a;
    }
    return m;
}

static Bytes w1_encode(const Poly w1[K]) {
    Bytes out;
    for (int i = 0; i < K; i++) out = cat(out, pack_bits(w1[i], 6));
    return out;
}

// ---------- ключи ----------
struct SecretKey {
    Bytes rho, Kseed, tr;
    Poly s1[L], s2[K], t0[K];
};

static Bytes encode_sk(const SecretKey& sk) {
    Bytes out = cat(sk.rho, sk.Kseed, sk.tr);
    for (int i = 0; i < L; i++) out = cat(out, bitpack(sk.s1[i], ETA, 3));
    for (int i = 0; i < K; i++) out = cat(out, bitpack(sk.s2[i], ETA, 3));
    for (int i = 0; i < K; i++) out = cat(out, bitpack(sk.t0[i], 1 << (D - 1), D));
    return out;
}

static SecretKey decode_sk(const Bytes& b) {
    SecretKey sk;
    sk.rho = slice(b, 0, 32);
    sk.Kseed = slice(b, 32, 32);
    sk.tr = slice(b, 64, 64);
    size_t off = 128;
    for (int i = 0; i < L; i++, off += 96) sk.s1[i] = bitunpack(b, off, ETA, 3);
    for (int i = 0; i < K; i++, off += 96) sk.s2[i] = bitunpack(b, off, ETA, 3);
    for (int i = 0; i < K; i++, off += 32 * D) sk.t0[i] = bitunpack(b, off, 1 << (D - 1), D);
    return sk;
}

MldsaKeys MLDSA_keygen(const Bytes& xi) {
    Bytes e = shake256(cat(xi, u8b(K), u8b(L)), 128);
    SecretKey sk;
    sk.rho = slice(e, 0, 32);
    Bytes rho2 = slice(e, 32, 64);
    sk.Kseed = slice(e, 96, 32);

    Matrix A = expand_a(sk.rho);
    Poly s1h[L];
    for (int r = 0; r < L; r++) {
        sk.s1[r] = rej_bounded_poly(cat(rho2, le16(r)));
        s1h[r] = sk.s1[r];
        ntt(s1h[r]);
    }
    for (int r = 0; r < K; r++) sk.s2[r] = rej_bounded_poly(cat(rho2, le16(L + r)));

    Bytes pk = sk.rho;
    for (int i = 0; i < K; i++) {
        Poly acc{};
        for (int j = 0; j < L; j++) acc = padd(acc, pmul(A[i][j], s1h[j]));
        invntt(acc);
        Poly t = padd(acc, sk.s2[i]), t1, t0;
        for (int c = 0; c < 256; c++) {
            int a, b;
            power2round(t[c], a, b);
            t1[c] = a;
            t0[c] = modq(b);
        }
        sk.t0[i] = t0;
        pk = cat(pk, pack_bits(t1, 10));
    }
    sk.tr = shake256(pk, 64);

    MldsaKeys keys;
    keys.pk = pk;
    keys.sk = encode_sk(sk);
    return keys;
}

// ---------- подпись ----------
Bytes MLDSA_sign(const Bytes& skb, const Bytes& M, const Bytes& rnd, int* attempts) {
    SecretKey sk = decode_sk(skb);
    Matrix A = expand_a(sk.rho);
    Poly s1h[L], s2h[K], t0h[K];
    for (int i = 0; i < L; i++) { s1h[i] = sk.s1[i]; ntt(s1h[i]); }
    for (int i = 0; i < K; i++) {
        s2h[i] = sk.s2[i]; ntt(s2h[i]);
        t0h[i] = sk.t0[i]; ntt(t0h[i]);
    }

    Bytes mu = shake256(cat(sk.tr, u8b(0), u8b(0), M), 64);
    Bytes rho2 = shake256(cat(sk.Kseed, rnd, mu), 64);

    int kappa = 0, tries = 0;
    while (true) {
        tries++;
        Poly y[L], yh[L];
        for (int i = 0; i < L; i++) {
            y[i] = expand_mask_poly(rho2, kappa + i);
            yh[i] = y[i];
            ntt(yh[i]);
        }
        kappa += L;

        Poly w[K], w1[K];
        for (int i = 0; i < K; i++) {
            Poly acc{};
            for (int j = 0; j < L; j++) acc = padd(acc, pmul(A[i][j], yh[j]));
            invntt(acc);
            w[i] = acc;
            for (int c = 0; c < 256; c++) w1[i][c] = highbits(acc[c]);
        }

        Bytes ctilde = shake256(cat(mu, w1_encode(w1)), 32);
        Poly c = sample_in_ball(ctilde);
        ntt(c);

        Poly z[L], cs2[K];
        bool reject = false;
        for (int i = 0; i < L; i++) {
            Poly cs1 = pmul(c, s1h[i]);
            invntt(cs1);
            z[i] = padd(y[i], cs1);
            if (inf_norm(z[i]) >= GAMMA1 - BETA) reject = true;
        }
        for (int i = 0; i < K; i++) {
            cs2[i] = pmul(c, s2h[i]);
            invntt(cs2[i]);
            Poly r = psub(w[i], cs2[i]);
            int mx = 0;
            for (int j = 0; j < 256; j++) {
                int a = lowbits(r[j]);
                if (a < 0) a = -a;
                if (a > mx) mx = a;
            }
            if (mx >= GAMMA2 - BETA) reject = true;
        }
        if (reject) continue;

        // подсказки
        Poly h[K];
        int count = 0;
        bool bad = false;
        for (int i = 0; i < K; i++) {
            Poly ct0 = pmul(c, t0h[i]);
            invntt(ct0);
            if (inf_norm(ct0) >= GAMMA2) bad = true;
            Poly lo = psub(w[i], cs2[i]);          // w - cs2
            Poly hi = padd(lo, ct0);               // w - cs2 + ct0
            for (int j = 0; j < 256; j++) {
                h[i][j] = highbits(hi[j]) != highbits(lo[j]) ? 1 : 0;
                count += h[i][j];
            }
        }
        if (bad || count > OMEGA) continue;

        Bytes sig = ctilde;
        for (int i = 0; i < L; i++) sig = cat(sig, bitpack(z[i], GAMMA1, 18));
        Bytes hint(OMEGA + K, 0);
        int index = 0;
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < 256; j++)
                if (h[i][j]) hint[index++] = (uint8_t)j;
            hint[OMEGA + i] = (uint8_t)index;
        }
        if (attempts) *attempts = tries;
        return cat(sig, hint);
    }
}

// ---------- проверка ----------
bool MLDSA_verify(const Bytes& pk, const Bytes& M, const Bytes& sig) {
    if (pk.size() != 32 + 320 * K || sig.size() != 32 + 576 * L + OMEGA + K) return false;

    Bytes rho = slice(pk, 0, 32);
    Poly t1h[K];
    for (int i = 0; i < K; i++) {
        t1h[i] = unpack_bits(pk, 32 + 320 * i, 10);
        for (int c = 0; c < 256; c++) t1h[i][c] = modq((int64_t)t1h[i][c] << D);
        ntt(t1h[i]);
    }

    Bytes ctilde = slice(sig, 0, 32);
    Poly zh[L];
    for (int i = 0; i < L; i++) {
        Poly z = bitunpack(sig, 32 + 576 * i, GAMMA1, 18);
        if (inf_norm(z) >= GAMMA1 - BETA) return false;
        zh[i] = z;
        ntt(zh[i]);
    }

    // разбор подсказок (HintBitUnpack)
    size_t hoff = 32 + 576 * L;
    Poly h[K];
    int index = 0;
    for (int i = 0; i < K; i++) {
        h[i] = Poly{};
        int endi = sig[hoff + OMEGA + i];
        if (endi < index || endi > OMEGA) return false;
        int first = index;
        while (index < endi) {
            if (index > first && sig[hoff + index - 1] >= sig[hoff + index]) return false;
            h[i][sig[hoff + index]] = 1;
            index++;
        }
    }
    for (int i = index; i < OMEGA; i++)
        if (sig[hoff + i] != 0) return false;

    Matrix A = expand_a(rho);
    Bytes tr = shake256(pk, 64);
    Bytes mu = shake256(cat(tr, u8b(0), u8b(0), M), 64);
    Poly c = sample_in_ball(ctilde);
    ntt(c);

    Poly w1[K];
    for (int i = 0; i < K; i++) {
        Poly acc{};
        for (int j = 0; j < L; j++) acc = padd(acc, pmul(A[i][j], zh[j]));
        acc = psub(acc, pmul(c, t1h[i]));
        invntt(acc);
        for (int j = 0; j < 256; j++) w1[i][j] = use_hint(h[i][j], acc[j]);
    }
    Bytes c2 = shake256(cat(mu, w1_encode(w1)), 32);
    return c2 == ctilde;
}
