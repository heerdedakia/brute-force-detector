/*
 * homoglyph.c - OCR / visual homoglyph & lookalike spoofing detector.
 *
 * Two complementary layers (pure C11, zero heap allocations per event):
 *   1. Protected Brands (static + runtime-registered) in an open-addressed
 *      FNV-1a hash table of visual skeletons, plus 1-edit Damerau-Levenshtein.
 *   2. Brand-agnostic OCR/homoglyph rules for arbitrary/unseen domains
 *      (e.g. "vvipro", "rnycompany", "c0llege", "w1pro", Cyrillic lookalikes).
 */
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "homoglyph.h"
#include "parser.h"

#define BRAND_TABLE_SIZE 256
#define MAX_CUSTOM_BRANDS 64

static const char *BUILTIN_BRANDS[] = {
    "microsoft", "google", "amazon", "apple", "paypal",
    "netflix", "github", "facebook", "linkedin", "outlook",
    "office", "yahoo", "oracle", "adobe", "stripe",
    "icloud", "discord", "twitter", "instagram", "cloudflare",
    "dropbox", "whatsapp", "spotify", "windows", "samsung",
    "protonmail", "hotmail", "gmail", "salesforce", "zoom",
    "wipro", "infosys", "accenture", "cognizant", "capgemini",
    "zoho", "flipkart", "paytm", "phonepe", "razorpay",
    "hdfc", "icici", "cisco", "intel", "nvidia",
    "dell", "lenovo", "tesla", "uber", "airbnb",
    "shopify", "okta", "workday", "vmware", "atlassian"
};
#define BUILTIN_BRAND_COUNT ((int)(sizeof(BUILTIN_BRANDS) / sizeof(BUILTIN_BRANDS[0])))

typedef struct {
    int used;
    char skeleton[HOMOGLYPH_TOKEN_MAX];
    const char *brand;
} BrandSlot;

static char custom_brands[MAX_CUSTOM_BRANDS][HOMOGLYPH_TOKEN_MAX];
static int custom_brand_count = 0;
static BrandSlot brand_table[BRAND_TABLE_SIZE];
static int brand_table_ready = 0;

static unsigned int fnv1a(const char *s) {
    unsigned int h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (unsigned char)*s;
        h *= 16777619u;
    }
    return h;
}

static int is_i_confusable(unsigned char c) {
    return c == '1' || c == '!' || c == '|' || c == 'l' || c == 'i';
}

static char map_single_char(unsigned char c) {
    if (is_i_confusable(c)) return 'i';
    switch (c) {
    case '0': return 'o';
    case '3': return 'e';
    case '4':
    case '@': return 'a';
    case '5':
    case '$': return 's';
    case '6': return 'b';
    case '7': return 't';
    case '8': return 'b';
    case '9': return 'g';
    default:  return (char)c;
    }
}

void homoglyph_skeleton(const char *src, char *dst, int dst_size) {
    char lower[HOMOGLYPH_TOKEN_MAX];
    int len = 0;
    int out = 0;

    if (dst == NULL || dst_size <= 0) return;
    dst[0] = '\0';
    if (src == NULL) return;

    while (src[len] != '\0' && len < HOMOGLYPH_TOKEN_MAX - 1) {
        lower[len] = (char)tolower((unsigned char)src[len]);
        len++;
    }
    lower[len] = '\0';

    for (int i = 0; i < len && out < dst_size - 1; i++) {
        unsigned char c = (unsigned char)lower[i];
        unsigned char next = (unsigned char)lower[i + 1];

        /* Multi-character visual OCR confusions */
        if (c == 'r' && next == 'n') {
            dst[out++] = 'm';
            i++;
            continue;
        }
        if (c == 'v' && next == 'v') {
            dst[out++] = 'w';
            i++;
            continue;
        }
        if (c == 'c' && is_i_confusable(next) && next != 'i') {
            dst[out++] = 'd';
            i++;
            continue;
        }
        /* Handle UTF-8 Cyrillic common homoglyphs (а, е, о, р, с, х, і) */
        if (c == 0xD0 && next != '\0') {
            if (next == 0xB0) { dst[out++] = 'a'; i++; continue; }
            if (next == 0xB5) { dst[out++] = 'e'; i++; continue; }
            if (next == 0xBE) { dst[out++] = 'o'; i++; continue; }
            if (next == 0x80) { dst[out++] = 'r'; i++; continue; }
        }
        if (c == 0xD1 && next != '\0') {
            if (next == 0x80) { dst[out++] = 'p'; i++; continue; }
            if (next == 0x81) { dst[out++] = 'c'; i++; continue; }
            if (next == 0x85) { dst[out++] = 'x'; i++; continue; }
            if (next == 0x96) { dst[out++] = 'i'; i++; continue; }
        }

        dst[out++] = map_single_char(c);
    }
    dst[out] = '\0';
}

static void insert_brand_into_table(const char *brand) {
    char skel[HOMOGLYPH_TOKEN_MAX];
    homoglyph_skeleton(brand, skel, sizeof skel);
    unsigned int slot = fnv1a(skel) % BRAND_TABLE_SIZE;
    while (brand_table[slot].used) {
        if (strcmp(brand_table[slot].brand, brand) == 0) return;
        slot = (slot + 1) % BRAND_TABLE_SIZE;
    }
    brand_table[slot].used = 1;
    copy_text(brand_table[slot].skeleton, sizeof brand_table[slot].skeleton, skel);
    brand_table[slot].brand = brand;
}

static void init_brand_table(void) {
    if (brand_table_ready) return;
    memset(brand_table, 0, sizeof brand_table);
    for (int i = 0; i < BUILTIN_BRAND_COUNT; i++)
        insert_brand_into_table(BUILTIN_BRANDS[i]);
    for (int i = 0; i < custom_brand_count; i++)
        insert_brand_into_table(custom_brands[i]);
    brand_table_ready = 1;
}

int homoglyph_add_brand(const char *brand) {
    char clean[HOMOGLYPH_TOKEN_MAX];
    int len = 0;
    if (brand == NULL) return 0;
    init_brand_table();

    while (brand[len] != '\0' && len < HOMOGLYPH_TOKEN_MAX - 1) {
        unsigned char c = (unsigned char)brand[len];
        if (!isalnum(c)) return 0;
        clean[len] = (char)tolower(c);
        len++;
    }
    clean[len] = '\0';
    if (len < 3) return 0;

    for (int i = 0; i < BUILTIN_BRAND_COUNT; i++)
        if (strcmp(BUILTIN_BRANDS[i], clean) == 0) return 1;
    for (int i = 0; i < custom_brand_count; i++)
        if (strcmp(custom_brands[i], clean) == 0) return 1;
    if (custom_brand_count >= MAX_CUSTOM_BRANDS) return 0;

    copy_text(custom_brands[custom_brand_count], HOMOGLYPH_TOKEN_MAX, clean);
    insert_brand_into_table(custom_brands[custom_brand_count]);
    custom_brand_count++;
    return 1;
}

int homoglyph_brand_count(void) {
    return BUILTIN_BRAND_COUNT + custom_brand_count;
}

static const char *lookup_skeleton(const char *skel) {
    unsigned int slot = fnv1a(skel) % BRAND_TABLE_SIZE;
    while (brand_table[slot].used) {
        if (strcmp(brand_table[slot].skeleton, skel) == 0)
            return brand_table[slot].brand;
        slot = (slot + 1) % BRAND_TABLE_SIZE;
    }
    return NULL;
}

/* Classic Dynamic Programming Levenshtein Edit Distance (case-insensitive).
 * Uses O(min(m, n)) space via a rolling 1D DP row. */
int homoglyph_edit_distance(const char *a, const char *b) {
    if (a == NULL || b == NULL) return 999;
    int la = (int)strlen(a);
    int lb = (int)strlen(b);
    if (la > 127) la = 127;
    if (lb > 127) lb = 127;

    int prev[128], curr[128];
    for (int j = 0; j <= lb; j++) prev[j] = j;

    for (int i = 1; i <= la; i++) {
        curr[0] = i;
        unsigned char ca = (unsigned char)tolower((unsigned char)a[i - 1]);
        for (int j = 1; j <= lb; j++) {
            unsigned char cb = (unsigned char)tolower((unsigned char)b[j - 1]);
            int cost = (ca == cb) ? 0 : 1;
            int del = prev[j] + 1;
            int ins = curr[j - 1] + 1;
            int sub = prev[j - 1] + cost;
            int m = del < ins ? del : ins;
            curr[j] = m < sub ? m : sub;
        }
        for (int j = 0; j <= lb; j++) prev[j] = curr[j];
    }
    return prev[lb];
}

static int edit_distance_at_most_one(const char *a, const char *b) {
    int la = (int)strlen(a);
    int lb = (int)strlen(b);
    int diff = la - lb;
    if (diff < -1 || diff > 1) return 0;

    if (la == lb) {
        int mism = 0, first = -1, second = -1;
        for (int i = 0; i < la; i++) {
            if (a[i] != b[i]) {
                if (mism == 0) first = i;
                else if (mism == 1) second = i;
                mism++;
                if (mism > 2) return 0;
            }
        }
        if (mism <= 1) return 1;
        return second == first + 1 && a[first] == b[second] && a[second] == b[first];
    }
    return homoglyph_edit_distance(a, b) <= 1;
}

static void describe_technique(const char *lower_tok, char *out, int out_size) {
    if (strstr(lower_tok, "rn") != NULL)      copy_text(out, out_size, "OCR homoglyph (rn -> m)");
    else if (strstr(lower_tok, "vv") != NULL) copy_text(out, out_size, "OCR homoglyph (vv -> w)");
    else if (strstr(lower_tok, "cl") != NULL || strstr(lower_tok, "c1") != NULL)
        copy_text(out, out_size, "OCR homoglyph (cl/c1 -> d)");
    else if (strchr(lower_tok, '0') != NULL)  copy_text(out, out_size, "Digit substitution (0 -> o)");
    else if (strchr(lower_tok, '1') != NULL || strchr(lower_tok, '|') != NULL || strchr(lower_tok, '!') != NULL)
        copy_text(out, out_size, "Glyph substitution (1/! -> l/i)");
    else if (strpbrk(lower_tok, "3456789$@") != NULL)
        copy_text(out, out_size, "Leetspeak / symbol homoglyph");
    else
        copy_text(out, out_size, "Lookalike / typosquatting");
}

static int is_confusable_digit(unsigned char c) {
    return c == '0' || c == '1' || c == '3' || c == '4' || c == '5' || c == '7' || c == '8';
}

static int is_exact_known_brand(const char *lower) {
    for (int i = 0; i < BUILTIN_BRAND_COUNT; i++)
        if (strcmp(lower, BUILTIN_BRANDS[i]) == 0) return 1;
    for (int i = 0; i < custom_brand_count; i++)
        if (strcmp(lower, custom_brands[i]) == 0) return 1;
    return 0;
}

/* Brand-agnostic OCR/homoglyph anomaly detection for arbitrary/unknown names. */
static int check_generic_ocr_anomaly(const char *lower, int len, const char *skel, HomoglyphMatch *out, const char *raw_tok) {
    /* 1. Leading "rn" followed by a letter (zero normal English words start with "rn"). */
    if (lower[0] == 'r' && lower[1] == 'n' && isalpha((unsigned char)lower[2])) {
        if (out != NULL) {
            out->detected = 1;
            copy_text(out->token, sizeof out->token, raw_tok);
            copy_text(out->matched_brand, sizeof out->matched_brand, skel);
            copy_text(out->skeleton, sizeof out->skeleton, skel);
            copy_text(out->technique, sizeof out->technique, "Generic OCR homoglyph (leading rn -> m)");
        }
        return 1;
    }

    /* 2. Leading "vv" followed by a letter (zero normal English words start with "vv"). */
    if (lower[0] == 'v' && lower[1] == 'v' && isalpha((unsigned char)lower[2])) {
        if (out != NULL) {
            out->detected = 1;
            copy_text(out->token, sizeof out->token, raw_tok);
            copy_text(out->matched_brand, sizeof out->matched_brand, skel);
            copy_text(out->skeleton, sizeof out->skeleton, skel);
            copy_text(out->technique, sizeof out->technique, "Generic OCR homoglyph (leading vv -> w)");
        }
        return 1;
    }

    /* 3. Confusable symbols (!, |, $) or UTF-8 Cyrillic lookalikes anywhere in token. */
    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)lower[i];
        if (c == '!' || c == '|' || c == '$' || c >= 0x80) {
            if (out != NULL) {
                out->detected = 1;
                copy_text(out->token, sizeof out->token, raw_tok);
                copy_text(out->matched_brand, sizeof out->matched_brand, skel);
                copy_text(out->skeleton, sizeof out->skeleton, skel);
                copy_text(out->technique, sizeof out->technique,
                          c >= 0x80 ? "Unicode / Cyrillic homoglyph" : "Symbol homoglyph substitution");
            }
            return 1;
        }
    }

    /* 4. Confusable digits (0,1,3,4,5,7,8) flanked by letters (e.g. w1pro, c0mpany, g00gle),
     *    ignoring pure numeronyms like i18n / l10n / a11y. */
    for (int i = 1; i < len - 1; i++) {
        if (isalpha((unsigned char)lower[i - 1]) && is_confusable_digit((unsigned char)lower[i])) {
            int j = i;
            while (j < len && is_confusable_digit((unsigned char)lower[j])) j++;
            if (j < len && isalpha((unsigned char)lower[j])) {
                int digit_run = j - i;
                int is_numeronym = (i == 1 && j == len - 1 && digit_run >= 2);
                if (!is_numeronym) {
                    if (out != NULL) {
                        out->detected = 1;
                        copy_text(out->token, sizeof out->token, raw_tok);
                        copy_text(out->matched_brand, sizeof out->matched_brand, skel);
                        copy_text(out->skeleton, sizeof out->skeleton, skel);
                        describe_technique(lower, out->technique, sizeof out->technique);
                    }
                    return 1;
                }
            }
            i = j;
        }
    }
    return 0;
}

static int check_token(const char *raw_tok, HomoglyphMatch *out) {
    char lower[HOMOGLYPH_TOKEN_MAX];
    char skel[HOMOGLYPH_TOKEN_MAX];
    int len = 0;

    while (raw_tok[len] != '\0' && len < HOMOGLYPH_TOKEN_MAX - 1) {
        lower[len] = (char)tolower((unsigned char)raw_tok[len]);
        len++;
    }
    lower[len] = '\0';
    if (len < 4) return 0;

    homoglyph_skeleton(lower, skel, sizeof skel);

    /* Layer 1a: Exact visual-skeleton match against protected brands table. */
    const char *brand = lookup_skeleton(skel);
    if (brand != NULL) {
        if (strcmp(lower, brand) == 0) return 0;
        if (out != NULL) {
            out->detected = 1;
            copy_text(out->token, sizeof out->token, raw_tok);
            copy_text(out->matched_brand, sizeof out->matched_brand, brand);
            copy_text(out->skeleton, sizeof out->skeleton, skel);
            describe_technique(lower, out->technique, sizeof out->technique);
        }
        return 1;
    }

    /* Layer 1b: DP Levenshtein / 1-edit typosquatting against brands (dist <= 2 for len >= 7). */
    if (len >= 5 && !is_exact_known_brand(lower)) {
        for (int i = 0; i < BUILTIN_BRAND_COUNT; i++) {
            const char *b = BUILTIN_BRANDS[i];
            int blen = (int)strlen(b);
            int max_dist = blen >= 7 ? 2 : (blen >= 6 ? 1 : 0);
            if (max_dist == 0) continue;
            int diff = len - blen;
            if (diff < -max_dist || diff > max_dist) continue;
            if (edit_distance_at_most_one(lower, b) ||
                (max_dist >= 2 && homoglyph_edit_distance(lower, b) <= 2)) {
                if (out != NULL) {
                    out->detected = 1;
                    copy_text(out->token, sizeof out->token, raw_tok);
                    copy_text(out->matched_brand, sizeof out->matched_brand, b);
                    copy_text(out->skeleton, sizeof out->skeleton, skel);
                    copy_text(out->technique, sizeof out->technique, "Lookalike / typosquatting (edit distance)");
                }
                return 1;
            }
        }
        for (int i = 0; i < custom_brand_count; i++) {
            const char *b = custom_brands[i];
            int blen = (int)strlen(b);
            if (blen >= 5 && edit_distance_at_most_one(lower, b)) {
                if (out != NULL) {
                    out->detected = 1;
                    copy_text(out->token, sizeof out->token, raw_tok);
                    copy_text(out->matched_brand, sizeof out->matched_brand, b);
                    copy_text(out->skeleton, sizeof out->skeleton, skel);
                    copy_text(out->technique, sizeof out->technique, "Lookalike / typosquatting (edit distance)");
                }
                return 1;
            }
        }
    }

    /* Layer 2: Generic brand-agnostic OCR / homoglyph anomaly detection. */
    return check_generic_ocr_anomaly(lower, len, skel, out, raw_tok);
}

static int is_separator(char c) {
    return c == '@' || c == '.' || c == '-' || c == '_';
}

int homoglyph_check(const char *input, HomoglyphMatch *out) {
    HomoglyphMatch local;
    if (out == NULL) out = &local;
    memset(out, 0, sizeof *out);
    if (input == NULL || input[0] == '\0') return 0;

    init_brand_table();

    if (strpbrk(input, "@.-_") == NULL) {
        return check_token(input, out);
    }

    const char *at = strchr(input, '@');
    const char *passes[2] = { at ? at + 1 : input, at ? input : NULL };
    const char *ends[2]   = { input + strlen(input), at };

    for (int p = 0; p < 2; p++) {
        const char *cur = passes[p];
        const char *end = ends[p];
        if (cur == NULL || cur >= end) continue;

        while (cur < end) {
            while (cur < end && is_separator(*cur)) cur++;
            if (cur >= end) break;
            const char *tok_start = cur;
            while (cur < end && !is_separator(*cur)) cur++;
            int tok_len = (int)(cur - tok_start);
            if (tok_len >= 4 && tok_len < HOMOGLYPH_TOKEN_MAX) {
                char buf[HOMOGLYPH_TOKEN_MAX];
                memcpy(buf, tok_start, (size_t)tok_len);
                buf[tok_len] = '\0';
                if (check_token(buf, out)) return 1;
            }
        }
    }
    return 0;
}

static int same_non_digit_prefix(const char *a, const char *b) {
    int la = (int)strlen(a), lb = (int)strlen(b);
    while (la > 0 && isdigit((unsigned char)a[la - 1])) la--;
    while (lb > 0 && isdigit((unsigned char)b[lb - 1])) lb--;
    if (la == 0 || la != lb) return 0;
    for (int i = 0; i < la; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

int homoglyph_matches_target(const char *input, const char *target, HomoglyphMatch *out) {
    char sk_in[HOMOGLYPH_TOKEN_MAX], sk_tgt[HOMOGLYPH_TOKEN_MAX];
    if (input == NULL || target == NULL || input[0] == '\0' || target[0] == '\0') return 0;
    if (strcmp(input, target) == 0) return 0;
    /* Numbered accounts like user01 vs user02 or staff01 vs staff02 are not lookalikes. */
    if (same_non_digit_prefix(input, target)) return 0;

    int lin = (int)strlen(input), ltgt = (int)strlen(target);
    if (lin < 4 || ltgt < 4) return 0;

    homoglyph_skeleton(input, sk_in, sizeof sk_in);
    homoglyph_skeleton(target, sk_tgt, sizeof sk_tgt);

    int matched = (strcmp(sk_in, sk_tgt) == 0) || (ltgt >= 5 && homoglyph_edit_distance(input, target) <= 1);
    if (!matched) return 0;

    if (out != NULL) {
        out->detected = 1;
        copy_text(out->token, sizeof out->token, input);
        copy_text(out->matched_brand, sizeof out->matched_brand, target);
        copy_text(out->skeleton, sizeof out->skeleton, sk_in);
        copy_text(out->technique, sizeof out->technique,
                  strcmp(sk_in, sk_tgt) == 0 ? "Target username homoglyph" : "Target username typo (edit dist <= 1)");
    }
    return 1;
}
