// mlkem.cpp - ML-KEM-768 (FIPS 203) и гибридный комбинатор
#include "crypto.h"
#include <array>

static const int K = 3;            // размерность модуля для ML-KEM-768
static const int DU = 10;
static const int DV = 4;

typedef std::array<int, 256> Poly;

static int modq(int64_t x) {
    int r = (int)(x % KEM_Q);
    return r < 0 ? r + KEM_Q : r;
}

// ---------- NTT (алгоритмы 9, 10, 11 из FIPS 203) ----------
static void ntt(Poly& f) {
    int i = 1;
    for (int len = 128; len >= 2; len /= 2) {
        for (int start = 0; start < 256; start += 2 * len) {
            int zeta = KEM_ZETA[i++];
            for (int j = start; j < start + len; j++) {
                int t = modq((int64_t)zeta * f[j + len]);
                f[j + len] = modq(f[j] - t);
                f[j] = modq(f[j] + t);
            }
        }
    }
}

static void invntt(Poly& f) {
    int i = 127;
    for (int len = 2; len <= 128; len *= 2) {
        for (int start = 0; start < 256; start += 2 * len) {
            int zeta = KEM_ZETA[i--];
            for (int j = start; j < start + len; j++) {
                int t = f[j];
                f[j] = modq(t + f[j + len]);
                f[j + len] = modq((int64_t)zeta * (f[j + len] - t));
            }
        }
    }
    for (int j = 0; j < 256; j++) f[j] = modq((int64_t)f[j] * 3303);   // 128^-1 mod q
}

// умножение в домене NTT: 128 пар, BaseCaseMultiply
static Poly mul_ntt(const Poly& f, const Poly& g) {
    Poly h;
    for (int i = 0; i < 128; i++) {
        int64_t a0 = f[2 * i], a1 = f[2 * i + 1];
        int64_t b0 = g[2 * i], b1 = g[2 * i + 1];
        h[2 * i] = modq(a0 * b0 + a1 * b1 % KEM_Q * KEM_GAMMA[i]);
        h[2 * i + 1] = modq(a0 * b1 + a1 * b0);
    }
    return h;
}

static Poly add(const Poly& a, const Poly& b) {
    Poly r;
    for (int i = 0; i < 256; i++) r[i] = modq(a[i] + b[i]);
    return r;
}
static Poly sub(const Poly& a, const Poly& b) {
    Poly r;
    for (int i = 0; i < 256; i++) r[i] = modq(a[i] - b[i]);
    return r;
}

// ---------- сжатие ----------
static int compress(int x, int d) { return (int)((((uint32_t)x << d) + KEM_Q / 2) / KEM_Q) & ((1 << d) - 1); }
static int decompress(int y, int d) { return (int)(((uint32_t)y * KEM_Q + (1u << (d - 1))) >> d); }

// ---------- упаковка коэффициентов: d бит на коэффициент, little-endian ----------
static Bytes byte_encode(const Poly& f, int d) {
    Bytes out(32 * d, 0);
    int bit = 0;
    for (int i = 0; i < 256; i++) {
        for (int j = 0; j < d; j++) {
            if ((f[i] >> j) & 1) out[bit / 8] |= (uint8_t)(1 << (bit % 8));
            bit++;
        }
    }
    return out;
}

static Poly byte_decode(const Bytes& in, size_t off, int d) {
    Poly f;
    int bit = 0;
    for (int i = 0; i < 256; i++) {
        int v = 0;
        for (int j = 0; j < d; j++) {
            v |= ((in[off + bit / 8] >> (bit % 8)) & 1) << j;
            bit++;
        }
        f[i] = (d == 12) ? v % KEM_Q : v;
    }
    return f;
}

// ---------- выборки ----------
static Poly sample_ntt(const Bytes& seed) {
    Xof xof(seed, true);
    Poly a;
    int j = 0;
    while (j < 256) {
        Bytes c = xof.squeeze(3);
        int d1 = c[0] + 256 * (c[1] % 16);
        int d2 = c[1] / 16 + 16 * c[2];
        if (d1 < KEM_Q) a[j++] = d1;
        if (d2 < KEM_Q && j < 256) a[j++] = d2;
    }
    return a;
}

// CBD с eta = 2 из 128 байт
static Poly cbd2(const Bytes& b) {
    Poly f;
    for (int i = 0; i < 256; i++) {
        int x = 0, y = 0;
        for (int j = 0; j < 2; j++) {
            int p1 = 4 * i + j, p2 = 4 * i + 2 + j;
            x += (b[p1 / 8] >> (p1 % 8)) & 1;
            y += (b[p2 / 8] >> (p2 % 8)) & 1;
        }
        f[i] = modq(x - y);
    }
    return f;
}

static Poly prf_poly(const Bytes& seed, int N) {
    return cbd2(shake256(cat(seed, u8b((uint8_t)N)), 128));
}

typedef std::array<std::array<Poly, K>, K> Matrix;

static Matrix gen_matrix(const Bytes& rho) {
    Matrix A;
    for (int i = 0; i < K; i++)
        for (int j = 0; j < K; j++)
            A[i][j] = sample_ntt(cat(rho, u8b((uint8_t)j), u8b((uint8_t)i)));
    return A;
}

// ---------- K-PKE ----------
static Bytes encode_vec12(const Poly v[K]) {
    Bytes out;
    for (int i = 0; i < K; i++) out = cat(out, byte_encode(v[i], 12));
    return out;
}

// шифрование K-PKE: ek, сообщение m (32 байта), случайность r
static Bytes kpke_encrypt(const Bytes& ek, const Bytes& m, const Bytes& r) {
    Poly that[K];
    for (int i = 0; i < K; i++) that[i] = byte_decode(ek, 384 * i, 12);
    Bytes rho = slice(ek, 384 * K, 32);
    Matrix A = gen_matrix(rho);

    Poly y[K], e1[K], yh[K];
    for (int i = 0; i < K; i++) y[i] = prf_poly(r, i);
    for (int i = 0; i < K; i++) e1[i] = prf_poly(r, K + i);
    Poly e2 = prf_poly(r, 2 * K);
    for (int i = 0; i < K; i++) {
        yh[i] = y[i];
        ntt(yh[i]);
    }

    Bytes c1;
    for (int i = 0; i < K; i++) {
        Poly acc{};
        for (int j = 0; j < K; j++) acc = add(acc, mul_ntt(A[j][i], yh[j]));   // A^T * y^
        invntt(acc);
        acc = add(acc, e1[i]);
        Poly cu;
        for (int c = 0; c < 256; c++) cu[c] = compress(acc[c], DU);
        c1 = cat(c1, byte_encode(cu, DU));
    }

    Poly mu;
    for (int i = 0; i < 256; i++) mu[i] = decompress((m[i / 8] >> (i % 8)) & 1, 1);
    Poly v{};
    for (int j = 0; j < K; j++) v = add(v, mul_ntt(that[j], yh[j]));
    invntt(v);
    v = add(add(v, e2), mu);
    Poly cv;
    for (int c = 0; c < 256; c++) cv[c] = compress(v[c], DV);
    return cat(c1, byte_encode(cv, DV));
}

// ---------- ML-KEM ----------
MlkemKeys MLKEM_keygen(const Bytes& d, const Bytes& z) {
    Bytes g = sha3_512(cat(d, u8b(K)));
    Bytes rho = slice(g, 0, 32), sigma = slice(g, 32, 32);
    Matrix A = gen_matrix(rho);

    Poly s[K], e[K], that[K];
    for (int i = 0; i < K; i++) s[i] = prf_poly(sigma, i);
    for (int i = 0; i < K; i++) e[i] = prf_poly(sigma, K + i);
    for (int i = 0; i < K; i++) { ntt(s[i]); ntt(e[i]); }

    for (int i = 0; i < K; i++) {
        Poly acc{};
        for (int j = 0; j < K; j++) acc = add(acc, mul_ntt(A[i][j], s[j]));
        that[i] = add(acc, e[i]);
    }

    MlkemKeys keys;
    keys.ek = cat(encode_vec12(that), rho);
    keys.dk = cat(encode_vec12(s), keys.ek, sha3_256(keys.ek), z);
    return keys;
}

MlkemEnc MLKEM_encaps(const Bytes& ek, const Bytes& m) {
    Bytes g = sha3_512(cat(m, sha3_256(ek)));
    MlkemEnc out;
    out.K = slice(g, 0, 32);
    out.ct = kpke_encrypt(ek, m, slice(g, 32, 32));
    return out;
}

Bytes MLKEM_decaps(const Bytes& dk, const Bytes& ct) {
    Bytes ek = slice(dk, 384 * K, 384 * K + 32);
    Bytes h = slice(dk, 768 * K + 32, 32);
    Bytes z = slice(dk, 768 * K + 64, 32);

    Poly s[K];
    for (int i = 0; i < K; i++) s[i] = byte_decode(dk, 384 * i, 12);

    // u' = Decompress10(ByteDecode10(c1)),  v' = Decompress4(ByteDecode4(c2))
    Poly u[K];
    for (int i = 0; i < K; i++) {
        u[i] = byte_decode(ct, 32 * DU * i, DU);
        for (int c = 0; c < 256; c++) u[i][c] = decompress(u[i][c], DU);
    }
    Poly v = byte_decode(ct, 32 * DU * K, DV);
    for (int c = 0; c < 256; c++) v[c] = decompress(v[c], DV);

    // w = v' - NTT^-1(s^T o NTT(u'))
    Poly acc{};
    for (int i = 0; i < K; i++) {
        Poly uh = u[i];
        ntt(uh);
        acc = add(acc, mul_ntt(s[i], uh));
    }
    invntt(acc);
    Poly w = sub(v, acc);

    Bytes m(32, 0);
    for (int i = 0; i < 256; i++) m[i / 8] |= (uint8_t)(compress(w[i], 1) << (i % 8));

    Bytes g = sha3_512(cat(m, h));
    Bytes Kp = slice(g, 0, 32);
    Bytes ct2 = kpke_encrypt(ek, m, slice(g, 32, 32));
    if (ct2 == ct) return Kp;
    return shake256(cat(z, ct), 32);       // неявное отклонение
}

// K = SHA3-256(ss_MLKEM || ss_X25519 || ct_X25519 || pk_X25519 || "LAB4-HYBRID")
Bytes HYB_combine(const Bytes& ss_M, const Bytes& ss_X, const Bytes& ct_X, const Bytes& pk_X) {
    return sha3_256(cat(ss_M, ss_X, ct_X, pk_X, str2b("LAB4-HYBRID")));
}
