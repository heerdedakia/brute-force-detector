/*
 * homoglyph.h - OCR / visual homoglyph & lookalike spoofing detector.
 *
 * Detects deceptive lookalike strings in email domains and usernames
 * (for example "rnicrosoft" mimicking "microsoft", "paypa1" mimicking
 * "paypal", "g00gle" mimicking "google", "vvindows" mimicking "windows").
 *
 * Approach (pure C11, zero external libraries):
 *   1. Token extraction: splits an email/username on '@', '.', '-', '_'.
 *   2. Visual skeleton normalization: collapses multi-character OCR confusions
 *      ("rn" -> "m", "vv" -> "w", "c[l1|!]" -> "d") and single-character
 *      confusables ('0' -> 'o', '1'/'!'/'|'/'l'/'i' -> 'i', '3' -> 'e',
 *      '4'/'@' -> 'a', '5'/'$' -> 's', '7' -> 't', '8' -> 'b', '9' -> 'g').
 *   3. O(1) static open-addressed hash table lookup against protected brand
 *      skeletons, plus bounded Damerau-Levenshtein (distance <= 1) fallback
 *      for single-typo / transposition spoofs (e.g. "mircosoft", "microsft").
 *   4. Exact brand matches (like "alice@microsoft.com") are NOT flagged.
 */
#ifndef HOMOGLYPH_H
#define HOMOGLYPH_H

#define HOMOGLYPH_TOKEN_MAX     64
#define HOMOGLYPH_TECHNIQUE_MAX 64

typedef struct {
    int detected;                              /* 1 if spoofed, 0 otherwise          */
    char token[HOMOGLYPH_TOKEN_MAX];           /* offending segment (e.g. rnicrosoft) */
    char matched_brand[HOMOGLYPH_TOKEN_MAX];   /* canonical brand (e.g. microsoft)    */
    char skeleton[HOMOGLYPH_TOKEN_MAX];        /* normalized visual skeleton          */
    char technique[HOMOGLYPH_TECHNIQUE_MAX];   /* human-readable explanation          */
} HomoglyphMatch;

/* Computes the canonical visual skeleton of src into dst (always '\0'-terminated). */
void homoglyph_skeleton(const char *src, char *dst, int dst_size);

/* Dynamic-programming Levenshtein edit distance between two strings (case-insensitive). */
int homoglyph_edit_distance(const char *a, const char *b);

/* Inspects an email address or username for OCR / homoglyph spoofing.
 * Checks both known/custom protected brands (skeleton hash + DP edit distance) and
 * brand-agnostic visual anomalies (leading rn/vv, embedded confusable digits,
 * symbol/Cyrillic substitutions) so arbitrary domains like "vvipro" work too.
 * Returns 1 if a spoof is detected (and fills *out if non-NULL), 0 otherwise. */
int homoglyph_check(const char *input, HomoglyphMatch *out);

/* Checks if 'input' looks like a spoof of a specific target username (e.g. an
 * already-targeted account in the detector). Returns 1 if spoofed, 0 otherwise. */
int homoglyph_matches_target(const char *input, const char *target, HomoglyphMatch *out);

/* Register an additional protected brand/domain name (3..63 chars) at runtime.
 * Returns 1 if added or already present, 0 if invalid or capacity full. */
int homoglyph_add_brand(const char *brand);
int homoglyph_brand_count(void);

#endif
