// arch.cpp - дерево Меркла над блоками архива (8 листьев, блоки по 4 байта)
#include "crypto.h"

static const int LEAVES = 8;

static Bytes leaf_hash(int i, const Bytes& block) {
    return sha3_256(cat(u8b(0x00), u32be((uint32_t)i), block));
}
static Bytes node_hash(const Bytes& left, const Bytes& right) {
    return sha3_256(cat(u8b(0x01), left, right));
}

// T[1] = корень, T[8..15] = листья
std::vector<Bytes> ARCH_build(const Bytes& data) {
    std::vector<Bytes> T(2 * LEAVES);
    int nb = (int)((data.size() + 3) / 4);          // число блоков по 4 байта
    if (nb > LEAVES) nb = LEAVES;                   // защита: больше 8 листьев не бывает
    for (int i = 0; i < nb; i++) {
        size_t len = data.size() - 4 * i;
        if (len > 4) len = 4;
        T[LEAVES + i] = leaf_hash(i, slice(data, 4 * i, len));
    }
    for (int i = nb; i < LEAVES; i++) T[LEAVES + i] = Bytes(32, 0x00);   // листья-заполнители
    for (int r = LEAVES - 1; r >= 1; r--) T[r] = node_hash(T[2 * r], T[2 * r + 1]);
    return T;
}

// путь аутентификации: соседи узлов на пути от листа i к корню (3 хэша)
std::vector<Bytes> ARCH_path(const std::vector<Bytes>& T, int i) {
    std::vector<Bytes> path;
    path.push_back(T[(LEAVES + i) ^ 1]);
    path.push_back(T[((LEAVES + i) >> 1) ^ 1]);
    path.push_back(T[((LEAVES + i) >> 2) ^ 1]);
    return path;
}

bool ARCH_check(const Bytes& root, const std::vector<Bytes>& path, int i, const Bytes& block) {
    if (i < 0 || i >= LEAVES || path.size() != 3) return false;
    Bytes cur = leaf_hash(i, block);
    int node = LEAVES + i;
    for (int j = 0; j < 3; j++) {
        if (node & 1) cur = node_hash(path[j], cur);
        else          cur = node_hash(cur, path[j]);
        node >>= 1;
    }
    return cur == root;
}
