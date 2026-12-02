// modes.cpp - режимы командной строки: шифрование, расшифрование, подписи, гомоморфизм
#include "crypto.h"
#include <cstdio>

// ---------- гибридный обмен ключами X25519 + ML-KEM-768 ----------
struct HybResult {
    Bytes K;                  // итоговый ключ
    Bytes ek, ct;             // ML-KEM
    Bytes pkB, pkA;           // X25519: ключ Боба и эфемерный ключ Алисы (ct_X)
    Bytes ssM, ssX;
};

static HybResult hyb_run(const std::string& pass) {
    Drbg drbg("lab4-hyb", pass);
    Bytes d = drbg.take(32), z = drbg.take(32), m = drbg.take(32);
    Bytes skB = drbg.take(32), skA = drbg.take(32);

    MlkemKeys keys = MLKEM_keygen(d, z);
    Bytes pkX = x25519_base(skB);                    // Боб
    MlkemEnc enc = MLKEM_encaps(keys.ek, m);         // Алиса
    Bytes ctX = x25519_base(skA);
    Bytes ssX = x25519(skA, pkX);

    Bytes ssM2 = MLKEM_decaps(keys.dk, enc.ct);      // Боб
    Bytes ssX2 = x25519(skB, ctX);
    Bytes K = HYB_combine(ssM2, ssX2, ctX, pkX);
    Bytes K2 = HYB_combine(enc.K, ssX, ctX, pkX);
    if (K != K2) {
        printf("EROARE: cheile Alice/Bob nu coincid\n");
        exit(1);
    }

    HybResult r;
    r.K = K;
    r.ek = keys.ek;
    r.ct = enc.ct;
    r.pkB = pkX;
    r.pkA = ctX;
    r.ssM = enc.K;
    r.ssX = ssX;
    return r;
}

// ---------- ML-KEM-768 отдельно ----------
static Bytes mlkem_run(const std::string& pass, Bytes* ek, Bytes* dk, Bytes* ct) {
    Drbg drbg("lab4-mlkem", pass);
    Bytes d = drbg.take(32), z = drbg.take(32), m = drbg.take(32);
    MlkemKeys keys = MLKEM_keygen(d, z);
    MlkemEnc enc = MLKEM_encaps(keys.ek, m);
    Bytes K = MLKEM_decaps(keys.dk, enc.ct);
    if (K != enc.K) {
        printf("EROARE: decaps != encaps\n");
        exit(1);
    }
    if (ek) *ek = keys.ek;
    if (dk) *dk = keys.dk;
    if (ct) *ct = enc.ct;
    return K;
}

// ---------- архив ----------
struct ArchKeys {
    Bytes K, I, SEED, C;
};
static ArchKeys arch_keys(const std::string& pass) {
    Drbg drbg("lab4-arch", pass);
    ArchKeys a;
    a.K = drbg.take(32);
    a.I = drbg.take(16);
    a.SEED = drbg.take(32);
    a.C = drbg.take(32);
    return a;
}

// ---------- ElGamal ----------
static void egh_keys(const std::string& pass, Drbg& drbg, EgKey& key) {
    (void)pass;
    key = EG_keygen(drbg.take_u64());
}

static void print_eg_key(const EgKey& key) {
    printf("key: x=%llu h=%llu (p=%llu, g=%llu)\n", (unsigned long long)key.x, (unsigned long long)key.h,
           (unsigned long long)EG_P, (unsigned long long)EG_G);
}

static Bytes u32_pair(const EgCipher& c) {
    return cat(u32be((uint32_t)c.c1), u32be((uint32_t)c.c2));
}

static uint32_t rd32(const Bytes& b, size_t off) {
    return ((uint32_t)b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3];
}

// ======================= публичные функции =======================

int run_encrypt(const std::string& mode, const std::string& msg, const std::string& pass) {
    Bytes M = str2b(msg);

    if (mode == "hyb") {
        HybResult r = hyb_run(pass);
        print_hex("enc", seal(r.K, M));
        print_hex("key", r.K);
        print_hash("mlkem768-ek", r.ek);
        print_hash("mlkem768-ct", r.ct);
        print_hex("x25519-pk(B)", r.pkB);
        print_hex("x25519-pk(A)", r.pkA);
        print_hex("ss-mlkem", r.ssM);
        print_hex("ss-x25519", r.ssX);
        return 0;
    }

    if (mode == "mlkem") {
        Bytes ek, dk, ct;
        Bytes K = mlkem_run(pass, &ek, &dk, &ct);
        print_hex("enc", seal(K, M));
        print_hex("key", K);
        print_hash("ek", ek);
        print_hash("dk", dk);
        print_hash("ct", ct);
        return 0;
    }

    if (mode == "arch") {
        ArchKeys a = arch_keys(pass);
        Bytes enc = seal(a.K, M);
        Bytes cipher = slice(enc, 0, enc.size() - 16);      // дерево строится по шифртексту без метки
        if (cipher.size() > 32) {
            printf("EROARE: mesajul este prea lung pentru 8 frunze (maxim 32 de octeti)\n");
            return 1;
        }
        print_hex("enc", enc);
        print_hex("key", a.K);

        int nb = (int)((cipher.size() + 3) / 4);
        if (nb > 8) {                                       // в дереве только 8 листьев
            printf("EROARE: mesajul este prea lung pentru 8 frunze (maxim 32 de octeti)\n");
            return 1;
        }
        if (nb == 0) {
            printf("EROARE: mesaj gol\n");
            return 1;
        }
        std::vector<Bytes> T = ARCH_build(cipher);
        printf("blocuri: %d x 4 B (+ %d frunze de umplere)\n", nb, 8 - nb);
        for (int i = 0; i < nb; i++) {
            char label[32];
            snprintf(label, sizeof(label), "frunza[%d]", i);
            print_hex(label, T[8 + i]);
        }
        print_hex("radacina", T[1]);

        LmsKey lms = LMS_keygen(a.I, a.SEED);
        Bytes pk = LMS_pk(lms);
        Bytes sig = LMS_sign(lms, T[1], a.C);
        print_hash("lms-sig(radacina)", sig);
        printf("verificare semnatura LMS pe radacina: %s\n", LMS_verify(pk, T[1], sig) ? "OK" : "FAIL");

        int bi = nb > 2 ? 2 : nb - 1;                        // показываем блок 2 (или последний)
        size_t len = cipher.size() - 4 * bi;
        if (len > 4) len = 4;
        Bytes block = slice(cipher, 4 * bi, len);
        std::vector<Bytes> path = ARCH_path(T, bi);
        for (int j = 0; j < 3; j++) {
            char label[32];
            snprintf(label, sizeof(label), "cale[bloc %d][%d]", bi, j);
            print_hex(label, path[j]);
        }
        printf("verificare bloc %d cu calea Merkle: %s\n", bi, ARCH_check(T[1], path, bi, block) ? "OK" : "FAIL");
        Bytes bad = block;
        bad[0] ^= 0x01;
        printf("verificare bloc %d modificat: %s\n", bi, ARCH_check(T[1], path, bi, bad) ? "OK" : "FAIL");
        printf("verificare bloc %d pe pozitia %d: %s\n", bi, (bi + 1) % 8,
               ARCH_check(T[1], path, (bi + 1) % 8, block) ? "OK" : "FAIL");
        return 0;
    }

    if (mode == "egh") {
        Drbg drbg("lab4-egh", pass);
        EgKey key;
        egh_keys(pass, drbg, key);
        Bytes enc;
        for (size_t i = 0; i < M.size(); i++) {
            uint64_t k = 2 + drbg.take_u64() % (EG_P - 3);
            enc = cat(enc, u32_pair(EG_encrypt(key, M[i], k)));
        }
        print_hex("enc", enc);
        print_eg_key(key);
        return 0;
    }

    printf("EROARE: mod necunoscut -E%s\n", mode.c_str());
    return 1;
}

int run_decrypt(const std::string& mode, const std::string& enc_hex, const std::string& pass) {
    Bytes enc = unhex(enc_hex);

    if (mode == "hyb" || mode == "mlkem" || mode == "arch") {
        Bytes K;
        if (mode == "hyb") K = hyb_run(pass).K;
        else if (mode == "mlkem") K = mlkem_run(pass, 0, 0, 0);
        else K = arch_keys(pass).K;
        print_hex("key", K);
        Bytes M;
        if (unseal(K, enc, M)) printf("dec: %s\n", std::string(M.begin(), M.end()).c_str());
        else printf("dec: EROARE (eticheta invalida)\n");
        return 0;
    }

    if (mode == "egh") {
        Drbg drbg("lab4-egh", pass);
        EgKey key;
        egh_keys(pass, drbg, key);
        print_eg_key(key);
        if (enc.size() % 8 != 0)
            printf("avertisment: enc are %zu octeti, nu se imparte la 8; se ignora coada\n", enc.size());
        std::string out;
        for (size_t i = 0; i + 8 <= enc.size(); i += 8) {
            EgCipher c;
            c.c1 = rd32(enc, i);
            c.c2 = rd32(enc, i + 4);
            out += (char)EG_decrypt(key, c);
        }
        printf("dec: %s\n", out.c_str());
        return 0;
    }

    printf("EROARE: mod necunoscut -D%s\n", mode.c_str());
    return 1;
}

int run_sign(const std::string& mode, const std::string& msg, const std::string& pass) {
    Bytes M = str2b(msg);
    Bytes M2 = M;                         // сообщение с одним изменённым битом
    if (M2.empty()) M2.push_back(1);
    else M2[0] ^= 0x01;

    if (mode == "mldsa") {
        Drbg drbg("lab4-mldsa", pass);
        Bytes xi = drbg.take(32), rnd = drbg.take(32);
        MldsaKeys keys = MLDSA_keygen(xi);
        int attempts = 0;
        Bytes sig = MLDSA_sign(keys.sk, M, rnd, &attempts);
        printf("alg: ML-DSA-44 (FIPS 204)\n");
        print_hash("pk", keys.pk);
        print_hash("sig", sig);
        print_hex("pk[0..15]", slice(keys.pk, 0, 16));
        print_hex("sig[0..31]", slice(sig, 0, 32));
        printf("incercari (rejection sampling): %d\n", attempts);
        Bytes bad = sig;
        bad[sig.size() / 2] ^= 0x01;
        printf("verify: %s\n", MLDSA_verify(keys.pk, M, sig) ? "OK" : "FAIL");
        printf("verify (mesaj modificat): %s\n", MLDSA_verify(keys.pk, M2, sig) ? "OK" : "FAIL");
        printf("verify (semnatura alterata): %s\n", MLDSA_verify(keys.pk, M, bad) ? "OK" : "FAIL");
        return 0;
    }

    if (mode == "slhdsa") {
        Drbg drbg("lab4-slhdsa", pass);
        Bytes sk_seed = drbg.take(16), sk_prf = drbg.take(16), pk_seed = drbg.take(16), opt = drbg.take(16);
        SlhKeys keys = SLH_keygen(sk_seed, sk_prf, pk_seed);
        Bytes sig = SLH_sign(keys, M, opt);
        printf("alg: SLH-DSA-SHAKE-128f (FIPS 205)\n");
        print_hex("pk", cat(keys.pk_seed, keys.pk_root));
        print_hash("sig", sig);
        print_hex("R (sig[0..15])", slice(sig, 0, 16));
        Bytes bad = sig;
        bad[sig.size() / 2] ^= 0x01;
        printf("verify: %s\n", SLH_verify(keys, M, sig) ? "OK" : "FAIL");
        printf("verify (mesaj modificat): %s\n", SLH_verify(keys, M2, sig) ? "OK" : "FAIL");
        printf("verify (semnatura alterata): %s\n", SLH_verify(keys, M, bad) ? "OK" : "FAIL");
        return 0;
    }

    if (mode == "lms") {
        Drbg drbg("lab4-lms", pass);
        Bytes I = drbg.take(16), SEED = drbg.take(32), C = drbg.take(32);
        LmsKey key = LMS_keygen(I, SEED);
        Bytes pk = LMS_pk(key);
        Bytes sig = LMS_sign(key, M, C);
        printf("alg: LMS-SHAKE (M32, H5) + LM-OTS (N32, W8)\n");
        printf("pk: [RFC 8554 / SP 800-208]\n%s\n", hex(pk).c_str());
        print_hash("sig", sig);
        print_hex("q || tip (sig[0..7])", slice(sig, 0, 8));
        Bytes bad = sig;
        bad[sig.size() / 2] ^= 0x01;
        printf("verify: %s\n", LMS_verify(pk, M, sig) ? "OK" : "FAIL");
        printf("verify (mesaj modificat): %s\n", LMS_verify(pk, M2, sig) ? "OK" : "FAIL");
        printf("verify (semnatura alterata): %s\n", LMS_verify(pk, M, bad) ? "OK" : "FAIL");
        printf("stare: q = %u (urmatoarea cheie OTS)\n", key.q);
        Bytes sig2 = LMS_sign(key, M, C);          // вторая подпись использует следующий ключ OTS
        printf("a doua semnare: q = %u, verify: %s\n", key.q, LMS_verify(pk, M, sig2) ? "OK" : "FAIL");
        return 0;
    }

    printf("EROARE: mod necunoscut -S%s\n", mode.c_str());
    return 1;
}

// демонстрация мультипликативного гомоморфизма ElGamal
int run_homomorphic(const std::string& msg, const std::string& pass) {
    Bytes M = str2b(msg);
    if (M.size() < 2) {
        printf("EROARE: mesajul trebuie sa aiba cel putin 2 caractere\n");
        return 1;
    }
    Drbg drbg("lab4-egh", pass);
    EgKey key;
    egh_keys(pass, drbg, key);
    print_eg_key(key);

    std::vector<EgCipher> E;
    for (size_t i = 0; i < M.size(); i++) {
        uint64_t k = 2 + drbg.take_u64() % (EG_P - 3);
        E.push_back(EG_encrypt(key, M[i], k));
    }

    printf("E(m1) * E(m2) = E(m1 * m2 mod p), pe perechi de caractere vecine:\n");
    int bad = 0;
    for (size_t i = 0; i + 1 < M.size(); i++) {
        EgCipher prod = EG_mul(E[i], E[i + 1]);
        uint64_t dec = EG_decrypt(key, prod);
        uint64_t want = (uint64_t)M[i] * M[i + 1] % EG_P;
        bool ok = dec == want;
        if (!ok) bad++;
        printf("  '%c' * '%c': %3d * %3d = %5llu | produs (%llu, %llu) -> decriptat %5llu  %s\n", M[i], M[i + 1],
               M[i], M[i + 1], (unsigned long long)want, (unsigned long long)prod.c1, (unsigned long long)prod.c2,
               (unsigned long long)dec, ok ? "OK" : "FAIL");
    }

    // произведение всех шифртекстов
    EgCipher all = E[0];
    uint64_t want = M[0];
    for (size_t i = 1; i < M.size(); i++) {
        all = EG_mul(all, E[i]);
        want = want * M[i] % EG_P;
    }
    uint64_t dec = EG_decrypt(key, all);
    printf("produsul tuturor %zu caractere: asteptat %llu, decriptat %llu  %s\n", M.size(), (unsigned long long)want,
           (unsigned long long)dec, dec == want ? "OK" : "FAIL");
    if (dec != want) bad++;
    printf("omomorfism multiplicativ: %s\n", bad == 0 ? "OK" : "FAIL");

    // ElGamal ковкий (malleable): можно умножить шифртекст на E(2), не зная сообщения
    EgCipher two = EG_encrypt(key, 2, 12345);
    EgCipher mauled = EG_mul(E[0], two);
    printf("maleabilitate: E('%c') * E(2) -> decriptat %llu (= 2 * %d)\n", M[0],
           (unsigned long long)EG_decrypt(key, mauled), M[0]);
    return bad == 0 ? 0 : 1;
}
