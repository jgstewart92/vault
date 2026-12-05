/* The published test vectors of each standard the vault uses. */
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static size_t unhex(const char *hex, uint8_t *out)
{
    size_t n = 0;
    for (const char *p = hex; p[0] && p[1];) {
        if (*p == ' ' || *p == ':') { p++; continue; }
        unsigned v;
        sscanf(p, "%2x", &v);
        out[n++] = (uint8_t)v;
        p += 2;
    }
    return n;
}

static bool same(const uint8_t *got, const char *hex)
{
    uint8_t want[512];
    size_t n = unhex(hex, want);
    return !memcmp(got, want, n);
}

/* NIST's ACVP vectors (test/acvp/SOURCE.txt): one case a line, its fields hex, "-" for none. Every row is a check; a
   file that is missing or short fails, never skips. */
static int vectors;
static char line[40000];
static uint8_t va[9000], vb[9000], vc[9000], vd[9000], ve[9000];   /* the longest field is an 8,192-byte message */

static int next_row(FILE *f, char **field, int count)
{
    while (f && fgets(line, sizeof line, f)) {
        int n = 0;
        for (char *t = strtok(line, " \n"); t && n < count; t = strtok(NULL, " \n")) field[n++] = t;
        if (n == count) return 1;
    }
    return 0;
}

static size_t field_bytes(const char *hex, uint8_t *out) { return strcmp(hex, "-") ? unhex(hex, out) : 0; }

static FILE *vector_file(const char *name)
{
    char path[128];
    snprintf(path, sizeof path, "test/acvp/%s", name);
    FILE *f = fopen(path, "r");
    CHECK(f != NULL, "%s opens", path);
    return f;
}

static void rows_seen(FILE *f, const char *name, int rows, int want)
{
    if (f) fclose(f);
    CHECK(rows == want, "%s: %d rows, %d wanted", name, rows, want);
    vectors += rows;
}

static void hash_vectors(const char *name, int kind, int want)
{
    FILE *f = vector_file(name);
    char *x[4];
    int rows = 0;
    for (; next_row(f, x, 4); rows++) {   /* tcId output-bytes msg md */
        size_t n = field_bytes(x[2], va), md = field_bytes(x[3], vb), out = (size_t)atoi(x[1]);
        if (kind == 256) sha3_256(va, n, vc);
        else if (kind == 512) sha3_512(va, n, vc);
        else if (kind == 128) shake128(va, n, vc, out);
        else shake256(va, n, vc, out);
        CHECK(md == (kind == 256 || kind == 512 ? (size_t)kind / 8 : out) && !memcmp(vc, vb, md), "%s tcId %s", name, x[0]);
    }
    rows_seen(f, name, rows, want);
}

static void mlkem_vectors(void)
{
    uint8_t ek[MLKEM1024_EK], dk[MLKEM1024_DK], c[MLKEM1024_CT], k[32];
    char *x[6];
    int rows = 0;
    FILE *f = vector_file("mlkem1024-keygen.txt");
    for (; next_row(f, x, 5); rows++) {   /* tcId d z ek dk */
        unhex(x[1], va); unhex(x[2], vb);
        bool sizes = unhex(x[3], vc) == MLKEM1024_EK && unhex(x[4], vd) == MLKEM1024_DK;
        mlkem1024_keypair_derand(va, vb, ek, dk);
        CHECK(sizes && !memcmp(ek, vc, MLKEM1024_EK) && !memcmp(dk, vd, MLKEM1024_DK), "ML-KEM-1024 keyGen tcId %s", x[0]);
    }
    rows_seen(f, "mlkem1024-keygen.txt", rows, 25);

    f = vector_file("mlkem1024-encaps.txt");
    for (rows = 0; next_row(f, x, 6); rows++) {   /* tcId ek dk m c k */
        size_t en = unhex(x[1], va), dn = unhex(x[2], vb);
        unhex(x[3], vc); unhex(x[4], vd); unhex(x[5], ve);
        bool made = mlkem1024_encaps_derand(va, en, vc, c, k);
        CHECK(made && !memcmp(c, vd, MLKEM1024_CT) && !memcmp(k, ve, 32), "ML-KEM-1024 encapsulation tcId %s", x[0]);
        memset(k, 0, 32);
        CHECK(mlkem1024_decaps(vb, dn, vd, MLKEM1024_CT, k) && !memcmp(k, ve, 32), "ML-KEM-1024 decapsulates its encapsulation tcId %s", x[0]);
    }
    rows_seen(f, "mlkem1024-encaps.txt", rows, 25);

    f = vector_file("mlkem1024-decaps.txt");
    for (rows = 0; next_row(f, x, 5); rows++) {   /* tcId valid dk c k: k is the implicit-rejection key when valid is 0 */
        size_t dn = unhex(x[2], va), cn = unhex(x[3], vb);
        unhex(x[4], vc);
        CHECK(mlkem1024_decaps(va, dn, vb, cn, k) && !memcmp(k, vc, 32), "ML-KEM-1024 decapsulation (%s) tcId %s",
              *x[1] == '1' ? "valid" : "implicit rejection", x[0]);
    }
    rows_seen(f, "mlkem1024-decaps.txt", rows, 10);

    f = vector_file("mlkem1024-keycheck.txt");
    for (rows = 0; next_row(f, x, 4); rows++) {   /* tcId ek|dk passed key */
        size_t n = unhex(x[3], va);
        bool want = *x[2] == '1', is_ek = !strcmp(x[1], "ek");
        bool got = is_ek ? mlkem1024_ek_check(va, n) : mlkem1024_dk_check(va, n);
        CHECK(got == want, "ML-KEM-1024 %s check tcId %s: %s", is_ek ? "modulus" : "hash", x[0], want ? "kept" : "refused");
        if (is_ek) CHECK(mlkem1024_encaps_derand(va, n, vc, c, k) == want, "encaps %s tcId %s", want ? "takes the key" : "refuses the key", x[0]);
        else CHECK(mlkem1024_decaps(va, n, c, MLKEM1024_CT, k) == want, "decaps %s tcId %s", want ? "takes the key" : "refuses the key", x[0]);
    }
    rows_seen(f, "mlkem1024-keycheck.txt", rows, 20);
}

/* what the vectors do not cover: wrong lengths refused, and the implicit rejection's key */
static void mlkem_edges(void)
{
    uint8_t d[32], z[32], m[32], ek[MLKEM1024_EK], dk[MLKEM1024_DK], c[MLKEM1024_CT + 1], k[32], k2[32], want[32];
    for (int i = 0; i < 32; i++) { d[i] = (uint8_t)i; z[i] = (uint8_t)(0x40 + i); m[i] = (uint8_t)(0x80 + i); }
    mlkem1024_keypair_derand(d, z, ek, dk);
    CHECK(mlkem1024_encaps_derand(ek, sizeof ek, m, c, k), "encaps takes its own key");
    CHECK(!mlkem1024_encaps_derand(ek, sizeof ek - 1, m, c, k2) && !mlkem1024_encaps_derand(ek, sizeof ek + 1, m, c, k2) &&
          !mlkem1024_encaps_derand(NULL, sizeof ek, m, c, k2), "encaps refuses an ek of the wrong length");
    CHECK(!mlkem1024_decaps(dk, sizeof dk - 1, c, MLKEM1024_CT, k2) && !mlkem1024_decaps(dk, sizeof dk + 1, c, MLKEM1024_CT, k2),
          "decaps refuses a dk of the wrong length");
    CHECK(!mlkem1024_decaps(dk, sizeof dk, c, MLKEM1024_CT - 1, k2) && !mlkem1024_decaps(dk, sizeof dk, c, MLKEM1024_CT + 1, k2),
          "decaps refuses a ciphertext of the wrong length");
    uint8_t bad[MLKEM1024_EK];
    memcpy(bad, ek, sizeof bad);
    bad[0] = 0xff; bad[1] |= 0x0f;   /* the first coefficient 4095: not below q */
    CHECK(!mlkem1024_ek_check(bad, sizeof bad) && !mlkem1024_encaps_derand(bad, sizeof bad, m, c, k2), "the modulus check refuses a coefficient of 4095");
    memcpy(bad, ek, sizeof bad);
    bad[1] = (uint8_t)((bad[1] & 0x0f) | 0xd0); bad[2] = 0xd0;   /* the second coefficient 0xd0d = 3341 */
    CHECK(!mlkem1024_ek_check(bad, sizeof bad), "the modulus check refuses a coefficient of 3341");
    memcpy(bad, ek, sizeof bad);
    bad[4 * 384 - 2] &= 0x0f; bad[4 * 384 - 1] = 0xd0;   /* the last coefficient 0xd00 = 3328 = q - 1 */
    CHECK(mlkem1024_ek_check(bad, sizeof bad), "the modulus check keeps a coefficient of q - 1");
    uint8_t bad_dk[MLKEM1024_DK];
    memcpy(bad_dk, dk, sizeof bad_dk);
    bad_dk[384 * 4 + 5] ^= 1;   /* the ek inside dk does not hash to its H */
    CHECK(!mlkem1024_dk_check(bad_dk, sizeof bad_dk) && !mlkem1024_decaps(bad_dk, sizeof bad_dk, c, MLKEM1024_CT, k2), "the hash check refuses a dk whose ek was changed");

    CHECK(mlkem1024_decaps(dk, sizeof dk, c, MLKEM1024_CT, k2) && !memcmp(k, k2, 32), "decaps gives encaps's key");
    uint8_t jin[32 + MLKEM1024_CT];
    for (int at = 0; at < MLKEM1024_CT; at += 389) {   /* a changed byte anywhere: J(z || c), not the key and not an error */
        c[at] ^= 0x10;
        memcpy(jin, z, 32); memcpy(jin + 32, c, MLKEM1024_CT);
        shake256(jin, sizeof jin, want, 32);
        CHECK(mlkem1024_decaps(dk, sizeof dk, c, MLKEM1024_CT, k2) && memcmp(k2, k, 32) && !memcmp(k2, want, 32),
              "implicit rejection: a tampered ciphertext (byte %d) gives J(z || c)", at);
        c[at] ^= 0x10;
    }
    uint8_t k3[32];
    CHECK(mlkem1024_keypair(ek, dk) && mlkem1024_encaps(ek, sizeof ek, c, k2) && mlkem1024_decaps(dk, sizeof dk, c, MLKEM1024_CT, k3) &&
          !memcmp(k2, k3, 32), "random keypair and encaps: both sides share the key");

    /* the key the page made with core.wasm's mlkem1024_encaps export (test/wasm.html), for the first keyGen row's ek:
       only in the WebAssembly run, where the page puts it in */
    FILE *js = fopen("test/mlkem-js.bin", "rb");
    if (js) {
        uint8_t got[MLKEM1024_CT + 32];
        size_t n = fread(got, 1, sizeof got, js);
        fclose(js);
        FILE *f = vector_file("mlkem1024-keygen.txt");
        char *x[5];
        bool row = next_row(f, x, 5);
        if (f) fclose(f);
        size_t dn = row ? unhex(x[4], va) : 0;
        CHECK(n == sizeof got && mlkem1024_decaps(va, dn, got, MLKEM1024_CT, k3) && !memcmp(k3, got + MLKEM1024_CT, 32),
              "mlkem: the core.wasm export's encapsulation decapsulates to its key");
        if (n == sizeof got && !memcmp(k3, got + MLKEM1024_CT, 32)) printf("mlkem: the core.wasm export's encapsulation decapsulates to its key\n");
    }
}

int main(void)
{
    uint8_t out[1024];
    const char *abc = "abc", *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    char *million = malloc(1000000);
    memset(million, 'a', 1000000);

    sha1(abc, 3, out); CHECK(same(out, "a9993e364706816aba3e25717850c26c9cd0d89d"), "sha1 abc");
    sha1(million, 1000000, out); CHECK(same(out, "34aa973cd4c4daa4f61eeb2bdbad27316534016f"), "sha1 million");
    sha256("", 0, out); CHECK(same(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256 empty");
    sha256(abc, 3, out); CHECK(same(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256 abc");
    sha256(two, strlen(two), out); CHECK(same(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "sha256 448 bits");
    sha256(million, 1000000, out); CHECK(same(out, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "sha256 million");
    sha512(abc, 3, out);
    CHECK(same(out, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
                    "454d4423643ce80e2a9ac94fa54ca49f"), "sha512 abc");
    sha512(million, 1000000, out);
    CHECK(same(out, "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31b"
                    "eb009c5c2c49aa2e4eadb217ad8cc09b"), "sha512 million");

    uint8_t key[256];
    memset(key, 0x0b, 20);
    hmac_sha1(key, 20, "Hi There", 8, out); CHECK(same(out, "b617318655057264e28bc0b6fb378c8ef146be00"), "hmac-sha1 rfc2202 1");
    hmac_sha256(key, 20, "Hi There", 8, out);
    CHECK(same(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "hmac-sha256 rfc4231 1");
    hmac_sha512(key, 20, "Hi There", 8, out);
    CHECK(same(out, "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4"
                    "be9d914eeb61f1702e696c203a126854"), "hmac-sha512 rfc4231 1");
    memset(key, 0xaa, 131);
    const char *large = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(key, 131, large, strlen(large), out);
    CHECK(same(out, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"), "hmac-sha256 rfc4231 6");
    hmac_sha512(key, 131, large, strlen(large), out);
    CHECK(same(out, "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e52"
                    "95e64f73f63f0aec8b915a985d786598"), "hmac-sha512 rfc4231 6");

    /* PBKDF2-HMAC-SHA-256: RFC 7914 section 11; the RFC 6070 inputs with SHA-256 (values from OpenSSL and Python's
       hashlib); Bitwarden's sdk-internal crates/bitwarden-crypto keys/kdf.rs test_master_key_derive_pbkdf2 and
       master_key.rs test_password_hash_pbkdf2 (the key, then one iteration over the password) */
    pbkdf2_sha256("passwd", 6, "salt", 4, 1, out, 64);
    CHECK(same(out, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"), "pbkdf2-sha256 rfc7914 1");
    pbkdf2_sha256("Password", 8, "NaCl", 4, 80000, out, 64);
    CHECK(same(out, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"), "pbkdf2-sha256 rfc7914 2");
    pbkdf2_sha256("password", 8, "salt", 4, 1, out, 32);
    CHECK(same(out, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"), "pbkdf2-sha256 c=1");
    pbkdf2_sha256("password", 8, "salt", 4, 2, out, 32);
    CHECK(same(out, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"), "pbkdf2-sha256 c=2");
    pbkdf2_sha256("password", 8, "salt", 4, 4096, out, 32);
    CHECK(same(out, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"), "pbkdf2-sha256 c=4096");
    pbkdf2_sha256("passwordPASSWORDpassword", 24, "saltSALTsaltSALTsaltSALTsaltSALTsalt", 36, 4096, out, 40);
    CHECK(same(out, "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"), "pbkdf2-sha256 40 bytes");
    pbkdf2_sha256("pass\0word", 9, "sa\0lt", 5, 4096, out, 16);
    CHECK(same(out, "89b69d0516f829893c696226650a8687"), "pbkdf2-sha256 with NUL bytes");
    for (int i = 0; i < 100; i++) key[i] = (uint8_t)i;
    pbkdf2_sha256(key, 100, "salt of a key longer than a block", 33, 3, out, 70);
    CHECK(same(out, "f19a84b6d5972a2cbcd2878a6eabf95db727b0ea5845ea423d16af4a99b1db1bb4b246c0d8528d0754c0f4d75610ef1d15bb55de13f58a10adcbe6e719921664ae10934042b7"),
          "pbkdf2-sha256 a 100-byte password, 70 bytes (OpenSSL's value)");
    pbkdf2_sha256("67t9b5g67$%Dh89n", 16, "test_key", 8, 10000, out, 32);
    CHECK(same(out, "1f4f68e29647b15ac250acd1118184518aa745a7fe95021b27c5402a16c3564b"), "pbkdf2-sha256 bitwarden sdk derive");
    uint8_t bw_master[32];
    pbkdf2_sha256("asdfasdf", 8, "test@bitwarden.com", 18, 100000, bw_master, 32);
    pbkdf2_sha256(bw_master, 32, "asdfasdf", 8, 1, out, 32);
    CHECK(same(out, "c26c9a751332059387ecffdafee71309b4a084a81dcc3a4fa949eefc3015b52c"), "pbkdf2-sha256 bitwarden sdk password hash (100,000)");

    /* HKDF-Expand-SHA-256: RFC 5869 A.1 to A.3 from their PRK; Bitwarden sdk-internal keys/utils.rs test_stretch_kdf_key */
    uint8_t prk[32], info[80];
    unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", prk);
    unhex("f0f1f2f3f4f5f6f7f8f9", info);
    CHECK(hkdf_sha256_expand(prk, 32, info, 10, out, 42) &&
          same(out, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), "hkdf-expand rfc5869 a.1");
    unhex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244", prk);
    for (int i = 0; i < 80; i++) info[i] = (uint8_t)(0xb0 + i);
    CHECK(hkdf_sha256_expand(prk, 32, info, 80, out, 82) &&
          same(out, "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
          "hkdf-expand rfc5869 a.2");
    unhex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04", prk);
    CHECK(hkdf_sha256_expand(prk, 32, NULL, 0, out, 42) &&
          same(out, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"), "hkdf-expand rfc5869 a.3");
    unhex("1f4f68e29647b15ac250acd1118184518aa745a7fe95021b27c5402a16c3564b", prk);
    CHECK(hkdf_sha256_expand(prk, 32, "enc", 3, out, 32) && same(out, "6f1fb22dee9825728fd77c5387adc3178e8678f93d84a3b671c5bdccbc15ed60") &&
          hkdf_sha256_expand(prk, 32, "mac", 3, out, 32) && same(out, "dd7fceea651bca265634221c4e1cb910303d7fa6d1f7c257e81a3055c1f9b39b"),
          "hkdf-expand bitwarden sdk stretch (enc, mac)");
    static uint8_t most[255 * 32 + 1];
    CHECK(hkdf_sha256_expand(prk, 32, "x", 1, most, 255 * 32) && !hkdf_sha256_expand(prk, 32, "x", 1, most, 255 * 32 + 1),
          "hkdf-expand gives 255 blocks and refuses one byte more");

    /* AES-256 decryption: FIPS 197 C.3 (one block: CBC with a zero IV), SP 800-38A F.2.6 CBC-AES256.Decrypt, Bitwarden
       sdk-internal aes256_cbc_hmac_sha256_ae.rs test_decrypt_testvector (its enc key, IV and data; PKCS#7 padding left) */
    uint8_t aes_key[32], aes_iv[16] = {0}, aes_ct[64];
    for (int i = 0; i < 32; i++) aes_key[i] = (uint8_t)i;
    unhex("8ea2b7ca516745bfeafc49904b496089", aes_ct);
    CHECK(aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 16, out) && same(out, "00112233445566778899aabbccddeeff"), "aes-256 fips197 c.3");
    unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", aes_key);
    unhex("000102030405060708090a0b0c0d0e0f", aes_iv);
    unhex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b", aes_ct);
    const char *f26 = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    CHECK(aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 64, out) && same(out, f26), "aes-256-cbc sp800-38a f.2.6");
    CHECK(aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 48, out) && same(out, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52ef"),
          "aes-256-cbc sp800-38a f.2.6, three blocks");
    CHECK(aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 64, aes_ct) && same(aes_ct, f26), "aes-256-cbc in place");
    CHECK(!aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 63, out) && !aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 17, out), "aes-256-cbc refuses a part block");
    for (int i = 0; i < 32; i++) aes_key[i] = (uint8_t)i;
    unhex("d8da2400c4ba965531936ea8b9e32aac", aes_iv);
    unhex("ea4d100fbd5224bcb6584043915e1eb224eb8243ffcfb7a849e7527ac18b1981", aes_ct);
    CHECK(aes256_cbc_decrypt(aes_key, aes_iv, aes_ct, 32, out) && !memcmp(out, "Bitwarden SDK test vector\7\7\7\7\7\7\7", 32), "aes-256-cbc bitwarden sdk vector");

    blake2b(out, 64, NULL, 0, abc, 3);
    CHECK(same(out, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc95"
                    "18d38aa8dbf1925ab92386edd4009923"), "blake2b abc (rfc7693)");
    blake2b(out, 64, NULL, 0, "", 0);
    CHECK(same(out, "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b"
                    "903a685b1448b755d56f701afe9be2ce"), "blake2b empty");

    uint8_t k32[32], nonce[24];
    for (int i = 0; i < 32; i++) k32[i] = (uint8_t)i;
    unhex("000000090000004a00000000", nonce);
    chacha20_block(k32, 1, nonce, out);
    CHECK(same(out, "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2"
                    "b5129cd1de164eb9cbd083e8a2503c4e"), "chacha20 block (rfc8439 2.3.2)");
    uint8_t pkey[32];
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pkey);
    const char *cfrg = "Cryptographic Forum Research Group";
    poly1305(pkey, cfrg, strlen(cfrg), out); CHECK(same(out, "a8061dc1305136c6c22b8baf0c0127a9"), "poly1305 (rfc8439 2.5.2)");

    uint8_t akey[32], an[12], aad[12];
    for (int i = 0; i < 32; i++) akey[i] = (uint8_t)(0x80 + i);
    unhex("070000004041424344454647", an);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    const char *sun = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t sn = strlen(sun);
    uint8_t sealed[256], back[256];
    chacha20poly1305_seal(akey, an, aad, 12, sun, sn, sealed);
    CHECK(same(sealed, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"), "aead ciphertext (rfc8439 2.8.2)");
    CHECK(same(sealed + sn, "1ae10b594f09e26a7e902ecbd0600691"), "aead tag (rfc8439 2.8.2)");
    CHECK(chacha20poly1305_open(akey, an, aad, 12, sealed, sn + 16, back) && !memcmp(back, sun, sn), "aead opens");
    sealed[5] ^= 1;
    CHECK(!chacha20poly1305_open(akey, an, aad, 12, sealed, sn + 16, back), "aead refuses a changed byte");

    uint8_t hin[16];
    unhex("000000090000004a0000000031415927", hin);
    hchacha20(k32, hin, out);
    CHECK(same(out, "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"), "hchacha20 (xchacha draft 2.2.1)");

    uint8_t pw[32], salt[16], secret[8], ad[12];
    memset(pw, 1, 32); memset(salt, 2, 16); memset(secret, 3, 8); memset(ad, 4, 12);
    CHECK(argon2id(pw, 32, salt, 16, secret, 8, ad, 12, 32, 3, 4, out, 32) &&
          same(out, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"), "argon2id (rfc9106 5.3)");
    CHECK(!argon2id(pw, 32, salt, 4, NULL, 0, NULL, 0, 32, 3, 4, out, 32), "argon2id refuses a 4-byte salt");

    uint32_t v, seen[10] = {0};
    for (int i = 0; i < 10000; i++) if (random_below(10, &v) && v < 10) seen[v]++;
    bool all = true;
    for (int i = 0; i < 10; i++) all = all && seen[i] > 800 && seen[i] < 1200;
    CHECK(all, "random_below spreads over 0..9");
    hash_vectors("sha3-256.txt", 256, 151);
    hash_vectors("sha3-512.txt", 512, 86);
    hash_vectors("shake128.txt", 128, 269);
    hash_vectors("shake256.txt", 257, 41);   /* 257: SHAKE256 */
    mlkem_vectors();
    mlkem_edges();
    free(million);
    if (failures) { printf("crypto FAIL %d of %d\n", failures, checks); return 1; }
    printf("crypto PASS %d vectors (%d of them NIST ACVP rows: SHA-3, SHAKE, ML-KEM-1024)\n", checks, vectors);
    return 0;
}
