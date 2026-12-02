// ec.cpp - кейс-стади: ElGamal на эллиптической кривой y^2 = x^3 + 2x + 2 mod 17
// Доказываем аддитивный гомоморфизм: E(M1) + E(M2) = E(M1 + M2)
#include "crypto.h"
#include <cstdio>
#include <cstdlib>

static const int P = 17;
static const int A = 2;
static const int N = 19;              // порядок точки G

struct Pt {
    int x, y;
    bool inf;
};

static Pt infinity() { Pt p = {0, 0, true}; return p; }
static bool same(const Pt& a, const Pt& b) {
    if (a.inf || b.inf) return a.inf == b.inf;
    return a.x == b.x && a.y == b.y;
}
static int md(int v) { return ((v % P) + P) % P; }
static int inv(int a) { return (int)modinv((uint64_t)md(a), P); }

static Pt add(const Pt& a, const Pt& b) {
    if (a.inf) return b;
    if (b.inf) return a;
    int s;
    if (a.x == b.x) {
        if (md(a.y + b.y) == 0) return infinity();       // P + (-P)
        s = md((3 * a.x * a.x + A) * inv(2 * a.y));       // удвоение
    } else {
        s = md((b.y - a.y) * inv(b.x - a.x));
    }
    Pt r;
    r.inf = false;
    r.x = md(s * s - a.x - b.x);
    r.y = md(s * (a.x - r.x) - a.y);
    return r;
}

static Pt neg(const Pt& a) {
    if (a.inf) return a;
    Pt r = a;
    r.y = md(-a.y);
    return r;
}

static Pt mul(int k, const Pt& a) {
    Pt r = infinity();
    for (int i = 0; i < k; i++) r = add(r, a);
    return r;
}

static std::string show(const Pt& p) {
    if (p.inf) return "O";
    return "(" + std::to_string(p.x) + "," + std::to_string(p.y) + ")";
}

struct EcCipher { Pt c1, c2; };

// E(M) = (kG, M + kH)
static EcCipher ec_encrypt(const Pt& H, const Pt& M, int k, const Pt& G) {
    EcCipher c;
    c.c1 = mul(k, G);
    c.c2 = add(M, mul(k, H));
    return c;
}

// D(C) = C2 - x*C1
static Pt ec_decrypt(int x, const EcCipher& c) { return add(c.c2, neg(mul(x, c.c1))); }

static EcCipher ec_add(const EcCipher& a, const EcCipher& b) {
    EcCipher r;
    r.c1 = add(a.c1, b.c1);
    r.c2 = add(a.c2, b.c2);
    return r;
}

int run_ec_homomorphic(const std::string& s1, const std::string& s2, const std::string& pass) {
    int m1 = atoi(s1.c_str()), m2 = atoi(s2.c_str());
    if (m1 < 0 || m2 < 0 || m1 >= N || m2 >= N) {
        printf("EROARE: M1 si M2 trebuie sa fie in [0, %d]\n", N - 1);
        return 1;
    }
    Pt G = {5, 1, false};

    // проверка: G лежит на кривой и порядок G равен 19
    int lhs = md(G.y * G.y), rhs = md(G.x * G.x * G.x + A * G.x + 2);
    printf("curba: y^2 = x^3 + 2x + 2 mod 17, G = %s, n = %d\n", show(G).c_str(), N);
    printf("G pe curba: %s, n*G = %s\n", lhs == rhs ? "da" : "NU", show(mul(N, G)).c_str());

    Drbg drbg("lab4-ec", pass);
    int x = 1 + (int)(drbg.take_u64() % (N - 1));
    int k1 = 1 + (int)(drbg.take_u64() % (N - 1));
    int k2 = 1 + (int)(drbg.take_u64() % (N - 1));
    Pt H = mul(x, G);
    printf("cheie privata x = %d, cheie publica H = xG = %s\n", x, show(H).c_str());

    // Сообщение m кодируется точкой m*G ("ElGamal в показателе"), m = 0 -> точка O
    Pt M1 = mul(m1, G), M2 = mul(m2, G);
    EcCipher E1 = ec_encrypt(H, M1, k1, G);
    EcCipher E2 = ec_encrypt(H, M2, k2, G);
    printf("M1 = %d -> %s,  k1 = %d\n", m1, show(M1).c_str(), k1);
    printf("M2 = %d -> %s,  k2 = %d\n", m2, show(M2).c_str(), k2);
    printf("E(M1) = (%s, %s)\n", show(E1.c1).c_str(), show(E1.c2).c_str());
    printf("E(M2) = (%s, %s)\n", show(E2.c1).c_str(), show(E2.c2).c_str());

    // корректность расшифрования
    Pt D1 = ec_decrypt(x, E1), D2 = ec_decrypt(x, E2);
    printf("decriptare: D(E(M1)) = %s (%s), D(E(M2)) = %s (%s)\n", show(D1).c_str(),
           same(D1, M1) ? "OK" : "FAIL", show(D2).c_str(), same(D2, M2) ? "OK" : "FAIL");

    // гомоморфизм: сумма шифртекстов покомпонентно
    EcCipher S = ec_add(E1, E2);
    printf("E(M1) + E(M2) = (%s, %s)\n", show(S.c1).c_str(), show(S.c2).c_str());
    Pt D = ec_decrypt(x, S);
    int msum = (m1 + m2) % N;
    Pt Msum = mul(msum, G);
    printf("D(E(M1) + E(M2)) = %s\n", show(D).c_str());
    printf("(M1 + M2) mod %d = %d, (M1 + M2)*G = %s\n", N, msum, show(Msum).c_str());
    printf("omomorfism aditiv: %s\n", same(D, Msum) ? "OK" : "FAIL");

    // находим число по точке (перебор по 19 значениям)
    for (int i = 0; i < N; i++) {
        if (same(mul(i, G), D)) {
            printf("valoarea decriptata: %d (M1 + M2 = %d)\n", i, m1 + m2);
            break;
        }
    }

    // E(M1+M2) с независимым случайным числом: шифртексты разные, но расшифровываются одинаково
    int k3 = 1 + (k1 + k2) % (N - 1);
    EcCipher Es = ec_encrypt(H, Msum, k3, G);
    printf("E(M1 + M2) cu alt k: (%s, %s) -> decriptat %s (%s)\n", show(Es.c1).c_str(), show(Es.c2).c_str(),
           show(ec_decrypt(x, Es)).c_str(), same(ec_decrypt(x, Es), Msum) ? "OK" : "FAIL");
    return same(D, Msum) ? 0 : 1;
}
