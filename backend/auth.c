/*
 * auth.c - pure C11 salted SHA-256 + HashTable user store (see auth.h).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "auth.h"
#include "platform.h"

/* ======================= SHA-256 (FIPS 180-4) ======================= */

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void auth_sha256_hex(const void *data, size_t len, char out_hex[AUTH_HASH_MAX]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    const uint8_t *bytes = (const uint8_t *)data;
    uint8_t block[64];
    size_t pos = 0;

    while (len - pos >= 64) {
        sha256_transform(state, bytes + pos);
        pos += 64;
    }
    size_t rem = len - pos;
    memset(block, 0, sizeof block);
    if (rem > 0) memcpy(block, bytes + pos, rem);
    block[rem] = 0x80;
    if (rem >= 56) {
        sha256_transform(state, block);
        memset(block, 0, sizeof block);
    }
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) block[63 - i] = (uint8_t)((bits >> (i * 8)) & 0xffu);
    sha256_transform(state, block);

    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        for (int s = 28, j = 0; j < 8; s -= 4, j++)
            out_hex[i * 8 + j] = HEX[(state[i] >> s) & 0xfu];
    }
    out_hex[64] = '\0';
}

void auth_hash_password(const char *salt, const char *password, char out_hex[AUTH_HASH_MAX]) {
    char buf[160];
    int n = snprintf(buf, sizeof buf, "%s:%s", salt ? salt : "", password ? password : "");
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof buf) n = (int)(sizeof buf - 1);
    auth_sha256_hex(buf, (size_t)n, out_hex);
}

/* ======================= persistence & store ======================= */

static int insert_user(AuthStore *store, const char *username, const char *salt,
                       const char *hash, const char *role) {
    AuthUser *u = (AuthUser *)calloc(1, sizeof(AuthUser));
    if (u == NULL) return 0;
    copy_text(u->username, EVENT_USER_MAX, username);
    copy_text(u->salt, AUTH_SALT_MAX, salt);
    copy_text(u->hash, AUTH_HASH_MAX, hash);
    copy_text(u->role, AUTH_ROLE_MAX, role && role[0] ? role : "user");
    if (!ht_put(store->users, u->username, u)) {
        free(u);
        return 0;
    }
    return 1;
}

static void write_user_line(const char *key, void *value, void *context) {
    (void)key;
    const AuthUser *u = (const AuthUser *)value;
    FILE *f = (FILE *)context;
    fprintf(f, "%s,%s,%s,%s\n", u->username, u->salt, u->hash, u->role);
}

static int save_users_file(const AuthStore *store) {
    if (store->file_path[0] == '\0') return 0;
    FILE *f = fopen(store->file_path, "wb");
    if (f == NULL) return 0;
    fprintf(f, "# Login Guard user database (username,salt,sha256_hex,role)\n");
    ht_for_each(store->users, write_user_line, f);
    return fclose(f) == 0;
}

static void make_salt(AuthStore *store, const char *username, char out_salt[AUTH_SALT_MAX]) {
    char seed[160], digest[AUTH_HASH_MAX];
    store->seq++;
    snprintf(seed, sizeof seed, "lg-salt:%s:%llu:%.6f", username, store->seq, platform_seconds());
    auth_sha256_hex(seed, strlen(seed), digest);
    memcpy(out_salt, digest, AUTH_SALT_MAX - 1);
    out_salt[AUTH_SALT_MAX - 1] = '\0';
}

static void seed_defaults(AuthStore *store) {
    static const char *DEFAULTS[][4] = {
        {"admin@microsoft.com",   "5a91c804e2b37f10", "Guard@2026",  "admin"},
        {"analyst@microsoft.com", "8d41a209c7e5b012", "Guard@2026",  "analyst"},
        {"alice@microsoft.com",   "3f7c910a6b2d4e81", "password123", "user"},
        {"admin",                 "9e2b4d11c8a05f37", "admin123",    "admin"}
    };
    for (int i = 0; i < 4; i++) {
        char hash[AUTH_HASH_MAX];
        auth_hash_password(DEFAULTS[i][1], DEFAULTS[i][2], hash);
        insert_user(store, DEFAULTS[i][0], DEFAULTS[i][1], hash, DEFAULTS[i][3]);
    }
    save_users_file(store);
}

static int load_users_file(AuthStore *store) {
    FILE *f = fopen(store->file_path, "rb");
    if (f == NULL) return 0;
    char line[256];
    int loaded = 0;
    while (fgets(line, sizeof line, f) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        if (len == 0 || line[0] == '#') continue;
        char *f0 = line;
        char *c1 = strchr(f0, ','); if (!c1) continue; *c1++ = '\0';
        char *c2 = strchr(c1, ','); if (!c2) continue; *c2++ = '\0';
        char *c3 = strchr(c2, ',');
        const char *role = "user";
        if (c3) { *c3++ = '\0'; if (*c3) role = c3; }
        if (strlen(f0) > 0 && strlen(f0) < EVENT_USER_MAX && strlen(c1) > 0 && strlen(c2) == 64) {
            if (insert_user(store, f0, c1, c2, role)) loaded++;
        }
    }
    fclose(f);
    return loaded;
}

int auth_store_init(AuthStore *store, const char *file_path) {
    memset(store, 0, sizeof *store);
    store->users = ht_create(32);
    if (store->users == NULL) return 0;
    if (file_path != NULL) copy_text(store->file_path, (int)sizeof store->file_path, file_path);
    if (load_users_file(store) == 0) seed_defaults(store);
    return 1;
}

void auth_store_free(AuthStore *store) {
    if (store == NULL) return;
    ht_destroy(store->users, free);
    store->users = NULL;
}

int auth_store_verify(const AuthStore *store, const char *username, const char *password) {
    if (store == NULL || store->users == NULL || username == NULL || password == NULL) return 0;
    const AuthUser *u = (const AuthUser *)ht_get(store->users, username);
    if (u == NULL) return 0;
    char candidate[AUTH_HASH_MAX];
    auth_hash_password(u->salt, password, candidate);
    unsigned char diff = 0;
    for (int i = 0; i < 64; i++) diff |= (unsigned char)(candidate[i] ^ u->hash[i]);
    return diff == 0;
}

int auth_store_register(AuthStore *store, const char *username, const char *password, const char *role) {
    if (store == NULL || store->users == NULL || username == NULL || password == NULL) return 0;
    size_t ulen = strlen(username), plen = strlen(password);
    if (ulen == 0 || ulen >= EVENT_USER_MAX || plen < 4 || plen > 64) return 0;
    if (ht_contains(store->users, username)) return -1;

    char salt[AUTH_SALT_MAX], hash[AUTH_HASH_MAX];
    make_salt(store, username, salt);
    auth_hash_password(salt, password, hash);
    if (!insert_user(store, username, salt, hash, role)) return 0;
    save_users_file(store);
    return 1;
}

int auth_store_count(const AuthStore *store) {
    return (store == NULL || store->users == NULL) ? 0 : ht_count(store->users);
}

void auth_generate_token(AuthStore *store, const char *username, long long now, char out_token[33]) {
    char seed[160], digest[AUTH_HASH_MAX];
    store->seq++;
    snprintf(seed, sizeof seed, "lg-tok:%s:%lld:%llu:%.6f",
             username ? username : "", now, store->seq, platform_seconds());
    auth_sha256_hex(seed, strlen(seed), digest);
    memcpy(out_token, digest, 32);
    out_token[32] = '\0';
}
