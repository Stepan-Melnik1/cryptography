// crypto.h - общие объявления для лабораторной 04 (постквантовая криптография)
#ifndef CRYPTO_H
#define CRYPTO_H

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

typedef std::vector<uint8_t> Bytes;

// ---------- вспомогательные функции для байтов (vars.cpp) ----------
Bytes cat(const Bytes& a, const Bytes& b);
Bytes cat(const Bytes& a, const Bytes& b, const Bytes& c);
Bytes cat(const Bytes& a, const Bytes& b, const Bytes& c, const Bytes& d);
Bytes cat(const Bytes& a, const Bytes& b, const Bytes& c, const Bytes& d, const Bytes& e);
Bytes str2b(const std::string& s);
Bytes slice(const Bytes& a, size_t from, size_t len);
Bytes u8b(uint8_t x);
Bytes u16be(uint16_t x);
Bytes u32be(uint32_t x);
std::string hex(const Bytes& a);
Bytes unhex(const std::string& s);
// печать в формате методички: подпись, потом hex (переносится строками по 59 символов)
void print_hex(const char* label, const Bytes& b);
void print_hash(const char* label, const Bytes& b);   // "<label>: N B sha3-256: <hash>"

// ---------- таблицы и константы (vars.cpp) ----------
// ML-KEM: q = 3329, корень 17;  ML-DSA: q = 8380417, корень 1753
extern const int KEM_Q;
extern const int DSA_Q;
extern int KEM_ZETA[128];      // 17^BitRev7(i) mod q
extern int KEM_GAMMA[128];     // 17^(2*BitRev7(i)+1) mod q
extern int DSA_ZETA[256];      // 1753^BitRev8(i) mod q
void init_tables();

// ---------- Keccak (keccak.cpp) ----------
void keccak(const uint8_t* in, size_t inlen, uint8_t* out, size_t outlen,
            size_t rate, uint8_t dsbyte);
Bytes sha3_256(const Bytes& in);
Bytes sha3_512(const Bytes& in);
Bytes shake128(const Bytes& in, size_t outlen);
Bytes shake256(const Bytes& in, size_t outlen);

// Поток SHAKE, из которого можно читать порциями
class Xof {
public:
    Xof(const Bytes& in, bool is128);
    void squeeze(uint8_t* out, size_t n);
    Bytes squeeze(size_t n);
private:
    uint64_t st[25];
    size_t rate;
    size_t pos;
    void permute();
};

// ---------- DRBG и симметричная схема (drbg.cpp) ----------
class Drbg {
public:
    Drbg(const std::string& label, const std::string& password);
    Bytes take(size_t n);
    uint64_t take_u64();            // little-endian
private:
    Xof xof;
};
Bytes seal(const Bytes& K, const Bytes& M);           // C || tag
bool  unseal(const Bytes& K, const Bytes& enc, Bytes& M);

// ---------- ML-KEM-768 (mlkem.cpp) ----------
struct MlkemKeys { Bytes ek, dk; };
struct MlkemEnc  { Bytes K, ct; };
MlkemKeys MLKEM_keygen(const Bytes& d, const Bytes& z);
MlkemEnc  MLKEM_encaps(const Bytes& ek, const Bytes& m);
Bytes     MLKEM_decaps(const Bytes& dk, const Bytes& ct);
Bytes     HYB_combine(const Bytes& ss_M, const Bytes& ss_X, const Bytes& ct_X, const Bytes& pk_X);

// X25519 (x25519.cpp)
Bytes x25519(const Bytes& scalar, const Bytes& point);
Bytes x25519_base(const Bytes& scalar);

// ---------- ML-DSA-44 (mldsa.cpp) ----------
struct MldsaKeys { Bytes pk, sk; };
MldsaKeys MLDSA_keygen(const Bytes& xi);
Bytes MLDSA_sign(const Bytes& sk, const Bytes& M, const Bytes& rnd, int* attempts);
bool  MLDSA_verify(const Bytes& pk, const Bytes& M, const Bytes& sig);

// ---------- SLH-DSA-SHAKE-128f (slh.cpp) ----------
struct SlhKeys { Bytes sk_seed, sk_prf, pk_seed, pk_root; };
SlhKeys SLH_keygen(const Bytes& sk_seed, const Bytes& sk_prf, const Bytes& pk_seed);
Bytes SLH_sign(const SlhKeys& sk, const Bytes& M, const Bytes& opt_rand);
bool  SLH_verify(const SlhKeys& pk, const Bytes& M, const Bytes& sig);

// ---------- LMS (lms.cpp) ----------
struct LmsKey {
    Bytes I, SEED;
    std::vector<Bytes> T;       // дерево, T[1] = корень, T[32..63] = листья
    uint32_t q;                 // состояние: номер следующего ключа OTS
};
LmsKey LMS_keygen(const Bytes& I, const Bytes& SEED);
Bytes  LMS_pk(const LmsKey& k);
Bytes  LMS_sign(LmsKey& k, const Bytes& M, const Bytes& C);
bool   LMS_verify(const Bytes& pk, const Bytes& M, const Bytes& sig);

// ---------- Архив: дерево Меркла (arch.cpp) ----------
std::vector<Bytes> ARCH_build(const Bytes& data);
std::vector<Bytes> ARCH_path(const std::vector<Bytes>& T, int i);
bool ARCH_check(const Bytes& root, const std::vector<Bytes>& path, int i, const Bytes& block);

// ---------- ElGamal (elgamal.cpp) ----------
extern const uint64_t EG_P;
extern const uint64_t EG_G;
struct EgCipher { uint64_t c1, c2; };
struct EgKey { uint64_t x, h; };
uint64_t modpow(uint64_t b, uint64_t e, uint64_t p);
uint64_t modinv(uint64_t a, uint64_t p);
EgKey    EG_keygen(uint64_t u);
EgCipher EG_encrypt(const EgKey& key, uint64_t m, uint64_t k);
uint64_t EG_decrypt(const EgKey& key, const EgCipher& c);
EgCipher EG_mul(const EgCipher& a, const EgCipher& b);

// ---------- ElGamal на эллиптической кривой, кейс-стади (ec.cpp) ----------
// y^2 = x^3 + 2x + 2 mod 17, G = (5,1), порядок n = 19
int run_ec_homomorphic(const std::string& m1, const std::string& m2, const std::string& pass);

// ---------- режимы командной строки (modes.cpp) ----------
int run_encrypt(const std::string& mode, const std::string& msg, const std::string& pass);
int run_decrypt(const std::string& mode, const std::string& enc_hex, const std::string& pass);
int run_sign(const std::string& mode, const std::string& msg, const std::string& pass);
int run_homomorphic(const std::string& msg, const std::string& pass);

#endif
