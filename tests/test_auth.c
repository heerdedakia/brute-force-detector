/* Unit tests for SHA-256 and salted AuthStore. */
#include <stdio.h>
#include <string.h>
#include "../backend/auth.h"

static int checks = 0, failures = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    printf("  FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

static void test_sha256_vectors(void) {
    printf("SHA-256 standard NIST test vectors\n");
    char hex[AUTH_HASH_MAX];
    auth_sha256_hex("", 0, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    auth_sha256_hex("abc", 3, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
}

static void test_store_lifecycle(void) {
    printf("AuthStore seeding, registration, verification, and persistence\n");
    const char *path = "test_auth_users_tmp.txt";
    remove(path);

    AuthStore s;
    CHECK(auth_store_init(&s, path) == 1);
    CHECK(auth_store_count(&s) == 4);
    CHECK(auth_store_verify(&s, "admin@microsoft.com", "Guard@2026") == 1);
    CHECK(auth_store_verify(&s, "admin@microsoft.com", "wrong") == 0);
    CHECK(auth_store_verify(&s, "admin", "admin123") == 1);

    CHECK(auth_store_register(&s, "rohan@wipro.com", "Secr3t!", "user") == 1);
    CHECK(auth_store_register(&s, "rohan@wipro.com", "Secr3t!", "user") == -1); /* duplicate */
    CHECK(auth_store_register(&s, "short", "12", "user") == 0);               /* password too short */
    CHECK(auth_store_verify(&s, "rohan@wipro.com", "Secr3t!") == 1);
    auth_store_free(&s);

    /* Reload from disk and verify salted SHA-256 persists cleanly */
    AuthStore reloaded;
    CHECK(auth_store_init(&reloaded, path) == 1);
    CHECK(auth_store_count(&reloaded) == 5);
    CHECK(auth_store_verify(&reloaded, "rohan@wipro.com", "Secr3t!") == 1);
    CHECK(auth_store_verify(&reloaded, "rohan@wipro.com", "badpass") == 0);

    char tok1[33], tok2[33];
    auth_generate_token(&reloaded, "rohan@wipro.com", 1000, tok1);
    auth_generate_token(&reloaded, "rohan@wipro.com", 1000, tok2);
    CHECK(strlen(tok1) == 32 && strcmp(tok1, tok2) != 0);

    auth_store_free(&reloaded);
    remove(path);
}

int main(void) {
    test_sha256_vectors();
    test_store_lifecycle();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
