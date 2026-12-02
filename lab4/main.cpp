// main.cpp - точка входа программы crypto (лабораторная 04, постквантовая криптография)
#include "crypto.h"
#include <cstdio>

static void usage() {
    printf("Utilizare:\n");
    printf("  crypto -Ehyb|-Emlkem|-Earch|-Eegh  MESAJ PAROLA   criptare\n");
    printf("  crypto -Dhyb|-Dmlkem|-Darch|-Degh  ENC PAROLA     decriptare (ENC in hex)\n");
    printf("  crypto -Smldsa|-Sslhdsa|-Slms      MESAJ PAROLA   semnare + verificare\n");
    printf("  crypto -Hegh                       MESAJ PAROLA   omomorfism multiplicativ ElGamal\n");
    printf("  crypto -Hec                        M1 M2 PAROLA   ElGamal pe curba eliptica (studiu de caz)\n");
}

int main(int argc, char** argv) {
    init_tables();
    if (argc < 4) {
        usage();
        return 1;
    }
    std::string opt = argv[1];
    if (opt.size() < 3 || opt[0] != '-') {
        usage();
        return 1;
    }
    char kind = opt[1];
    std::string mode = opt.substr(2);

    if (kind == 'E') return run_encrypt(mode, argv[2], argv[3]);
    if (kind == 'D') return run_decrypt(mode, argv[2], argv[3]);
    if (kind == 'S') return run_sign(mode, argv[2], argv[3]);
    if (kind == 'H' && mode == "egh") return run_homomorphic(argv[2], argv[3]);
    if (kind == 'H' && mode == "ec") {
        if (argc < 5) {
            usage();
            return 1;
        }
        return run_ec_homomorphic(argv[2], argv[3], argv[4]);
    }
    usage();
    return 1;
}
