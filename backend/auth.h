/*
 * auth.h - salted SHA-256 authentication store backed by a HashTable
 *          and persisted to data/users.txt.
 *
 * Pure C11, zero external libraries.
 */
#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>
#include "hashtable.h"
#include "parser.h"

#define AUTH_SALT_MAX 17   /* 16 hex chars + '\0' */
#define AUTH_HASH_MAX 65   /* 64 hex chars + '\0' */
#define AUTH_ROLE_MAX 16

typedef struct {
    char username[EVENT_USER_MAX];
    char salt[AUTH_SALT_MAX];
    char hash[AUTH_HASH_MAX];
    char role[AUTH_ROLE_MAX];
} AuthUser;

typedef struct {
    HashTable *users;          /* username -> AuthUser* */
    char file_path[300];
    unsigned long long seq;
} AuthStore;

/* Standard FIPS 180-4 SHA-256 digest as 64 lowercase hex characters. */
void auth_sha256_hex(const void *data, size_t len, char out_hex[AUTH_HASH_MAX]);

/* Computes salted password digest SHA-256(salt + ":" + password). */
void auth_hash_password(const char *salt, const char *password, char out_hex[AUTH_HASH_MAX]);

/* Initializes the store and loads users from file_path (seeds defaults if missing). */
int  auth_store_init(AuthStore *store, const char *file_path);
void auth_store_free(AuthStore *store);

/* Returns 1 if username exists and password matches, 0 otherwise. */
int  auth_store_verify(const AuthStore *store, const char *username, const char *password);

/* Adds a new user (password >= 4 chars), hashes with a unique salt, and saves.
 * Returns: 1 ok, 0 invalid input / error, -1 username already exists. */
int  auth_store_register(AuthStore *store, const char *username, const char *password, const char *role);

int  auth_store_count(const AuthStore *store);

/* Generates a 32-hex-char session token for an authenticated login. */
void auth_generate_token(AuthStore *store, const char *username, long long now, char out_token[33]);

#endif
