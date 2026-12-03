/* Unit tests for the OCR / homoglyph spoofing detector. */
#include <stdio.h>
#include <string.h>
#include "../backend/homoglyph.h"

static int checks = 0, failures = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    printf("  FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

static void test_skeletons(void) {
    printf("visual skeleton normalization\n");
    char skel[HOMOGLYPH_TOKEN_MAX];
    homoglyph_skeleton("rnicrosoft", skel, sizeof skel);
    CHECK(strcmp(skel, "microsoft") == 0);
    homoglyph_skeleton("RNICROSOFT", skel, sizeof skel);
    CHECK(strcmp(skel, "microsoft") == 0);
    homoglyph_skeleton("vvindows", skel, sizeof skel);
    CHECK(strcmp(skel, "windows") == 0);
    homoglyph_skeleton("c1oudflare", skel, sizeof skel);
    CHECK(strcmp(skel, "doudfiare") == 0);
}

static void test_spoofs_detected(void) {
    printf("OCR / homoglyph spoofs are detected\n");
    HomoglyphMatch m;

    CHECK(homoglyph_check("rnicrosoft", &m) == 1);
    CHECK(m.detected == 1 && strcmp(m.matched_brand, "microsoft") == 0);

    CHECK(homoglyph_check("alice@rnicrosoft.com", &m) == 1);
    CHECK(strcmp(m.token, "rnicrosoft") == 0 && strcmp(m.matched_brand, "microsoft") == 0);

    CHECK(homoglyph_check("admin@rn1cr0s0ft.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "microsoft") == 0);

    CHECK(homoglyph_check("pay@paypa1.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "paypal") == 0);

    CHECK(homoglyph_check("support@g00gle.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "google") == 0);

    CHECK(homoglyph_check("admin@vvindows.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "windows") == 0);

    CHECK(homoglyph_check("sec@c1oudflare.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "cloudflare") == 0);

    CHECK(homoglyph_check("help@arnazon.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "amazon") == 0);

    CHECK(homoglyph_check("user@mircosoft.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "microsoft") == 0);

    CHECK(homoglyph_check("rnicrosoft@gmail.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "microsoft") == 0);

    /* Indian/enterprise brands + arbitrary/unknown domains */
    CHECK(homoglyph_check("hr@vvipro.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "wipro") == 0);
    CHECK(homoglyph_check("user@1nfosys.com", &m) == 1);
    CHECK(strcmp(m.matched_brand, "infosys") == 0);
    CHECK(homoglyph_check("admin@rnycompany.com", &m) == 1);
    CHECK(homoglyph_check("student@c0llege.edu", &m) == 1);
    CHECK(homoglyph_check("staff@vvorkportal.org", &m) == 1);
    CHECK(homoglyph_check("it@w1pro.com", &m) == 1);

    /* Custom runtime brand registration */
    CHECK(homoglyph_add_brand("mycollege") == 1);
    CHECK(homoglyph_check("dean@rnyco1lege.edu", &m) == 1);

    /* DP edit distance and targeted-username matching */
    CHECK(homoglyph_edit_distance("microsoft", "microsoft") == 0);
    CHECK(homoglyph_edit_distance("microsoft", "mircosoft") == 2);
    CHECK(homoglyph_edit_distance("wipro", "wiprp") == 1);
    CHECK(homoglyph_matches_target("vvipro", "wipro", &m) == 1);
    CHECK(homoglyph_matches_target("rahui", "rahul", &m) == 1);
    CHECK(homoglyph_matches_target("staff01", "staff02", &m) == 0);
}

static void test_legit_not_flagged(void) {
    printf("legitimate emails and normal usernames are NOT flagged\n");
    HomoglyphMatch m;
    CHECK(homoglyph_check("alice@microsoft.com", &m) == 0);
    CHECK(homoglyph_check("admin@microsoft.com", &m) == 0);
    CHECK(homoglyph_check("alice@wipro.com", &m) == 0);
    CHECK(homoglyph_check("dev@infosys.com", &m) == 0);
    CHECK(homoglyph_check("intern@company.com", &m) == 0);
    CHECK(homoglyph_check("alice@i18n.org", &m) == 0);
    CHECK(homoglyph_check("bob@google.com", &m) == 0);
    CHECK(homoglyph_check("pay@paypal.com", &m) == 0);
    CHECK(homoglyph_check("employee01", &m) == 0);
    CHECK(homoglyph_check("staff08", &m) == 0);
    CHECK(homoglyph_check("admin", &m) == 0);
    CHECK(homoglyph_check("oracle", &m) == 0);
    CHECK(homoglyph_check("leak00_0001", &m) == 0);
    CHECK(homoglyph_check("", &m) == 0);
    CHECK(homoglyph_check(NULL, &m) == 0);
}

int main(void) {
    test_skeletons();
    test_spoofs_detected();
    test_legit_not_flagged();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
