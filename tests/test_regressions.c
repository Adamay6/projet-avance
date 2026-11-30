/// \file test_regressions.c
/// \brief Tests de la phase 1 : cas limites et régressions (RSA, Base64, aller-retour complet).
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../phase1_malek/phase1.h"
#include "../console_utf8.h"
#include "bilan.h"   /* format commun des tests */

#ifdef _WIN32
#include <windows.h>
#endif



static keyPair_t known_keys = {{17, 3233}, {2753, 3233}};

static int writeFile(const char *path, const void *data, size_t size) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    int ok = fwrite(data, 1, size, f) == size;
    if (fclose(f) != 0) ok = 0;
    return ok;
}

static int fileEquals(const char *path, const void *data, size_t size) {
    FILE *f = fopen(path, "rb");
    const unsigned char *expected = data;
    if (!f) return 0;
    int ok = 1;
    for (size_t i = 0; i < size; i++) {
        if (fgetc(f) != expected[i]) { ok = 0; break; }
    }
    if (fgetc(f) != EOF || ferror(f)) ok = 0;
    if (fclose(f) != 0) ok = 0;
    return ok;
}

static long fileSize(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    long size = fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    if (fclose(f) != 0) size = -1;
    return size;
}

static int sameKeys(const keyPair_t *a, const keyPair_t *b) {
    return a->pubKey.E == b->pubKey.E && a->pubKey.N == b->pubKey.N &&
           a->privKey.E == b->privKey.E && a->privKey.N == b->privKey.N;
}

static void testBase64(void) {
    const char *clear[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    const char *encoded[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    for (size_t i = 0; i < sizeof clear / sizeof clear[0]; i++) {
        size_t encoded_len = 999, decoded_len = 999;
        char *result = base64_encode((const unsigned char *)clear[i], strlen(clear[i]), &encoded_len);
        VERIF(result != NULL);
        if (result) {
            VERIF(encoded_len == strlen(encoded[i]));
            VERIF(result[encoded_len] == '\0');
            VERIF(strcmp(result, encoded[i]) == 0);
            unsigned char *back = base64_decode(result, encoded_len, &decoded_len);
            VERIF(back != NULL);
            if (back) {
                VERIF(decoded_len == strlen(clear[i]));
                VERIF(memcmp(back, clear[i], decoded_len) == 0);
            }
            free(back);
        }
        free(result);
    }

    const char *invalid[] = {"A", "AA", "!!!!", "====", "A===", "=AAA", "AA=A", "AA==AAAA", "Zh==", "Zm9=", "Zg==\n"};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        size_t size = 999;
        unsigned char *data = base64_decode(invalid[i], strlen(invalid[i]), &size);
        VERIF(data == NULL);
        VERIF(size == 0);
        free(data);
    }
    const char non_ascii[] = {(char)0xff, 'A', 'A', 'A'};
    size_t size = 999;
    unsigned char *bad = base64_decode(non_ascii, sizeof non_ascii, &size);
    VERIF(bad == NULL && size == 0);
    free(bad);
    char *empty = base64_encode(NULL, 0, &size);
    VERIF(empty && size == 0 && empty[0] == '\0');
    free(empty);
    bad = base64_decode(NULL, 0, &size);
    VERIF(bad && size == 0);
    free(bad);
    empty = base64_encode(NULL, 1, &size);
    VERIF(empty == NULL && size == 0);
    empty = base64_encode((const unsigned char *)"A", SIZE_MAX, &size);
    VERIF(empty == NULL && size == 0);
    VERIF(base64_encode((const unsigned char *)"A", 1, NULL) == NULL);
    VERIF(base64_decode("AAAA", 4, NULL) == NULL);

    base64_cleanup();
    base64_cleanup();
    bad = base64_decode("Zg==", 4, &size);
    VERIF(bad && size == 1 && bad[0] == 'f');
    free(bad);

#ifdef _WIN32
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    size_t page = info.dwPageSize;
    unsigned char *memory = VirtualAlloc(NULL, 2 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    VERIF(memory != NULL);
    if (memory) {
        DWORD old;
        int protected_page = VirtualProtect(memory, page, PAGE_NOACCESS, &old) != 0;
        VERIF(protected_page);
        if (protected_page) {
            memory[page] = '\0';
            bad = base64_decode((const char *)memory + page, 0, &size);
            VERIF(bad && size == 0);
            free(bad);
        }
        VERIF(VirtualFree(memory, 0, MEM_RELEASE) != 0);
    }
#endif
}

static void testKeys(void) {
    VERIF(keypair_valide(&known_keys));
    VERIF(save_keypair("valid.key", &known_keys) == 0);
    keyPair_t loaded = {{0, 0}, {0, 0}};
    VERIF(loadKeyPair("valid.key", &loaded) == 1);
    VERIF(sameKeys(&known_keys, &loaded));
    VERIF(saveKeyPair("other.key", &known_keys) == 1);
    VERIF(load_keypair("other.key", &loaded) == 0);
    VERIF(sameKeys(&known_keys, &loaded));

    const char *bad_files[] = {
        "", "DIYPG-KEYPAIR 2\nPUB 11 ca1\nPRIV ac1 ca1\n",
        "DIYPG-KEYPAIR 1\nPUB 11 ca1\n",
        "DIYPG-KEYPAIR 1\nPUB 0 ca1\nPRIV ac1 ca1\n",
        "DIYPG-KEYPAIR 1\nPUB 1 1\nPRIV 1 1\n",
        "DIYPG-KEYPAIR 1\nPUB ffff ca1\nPRIV ac1 ca1\n",
        "DIYPG-KEYPAIR 1\nPUB 11 100000001\nPRIV ac1 100000001\n",
        "DIYPG-KEYPAIR 1\nPUB 11 ca1\nPRIV 11 ca1\n",
        "DIYPG-KEYPAIR 1\nPUB 11 ca1\nPRIV ac1 ca1\nGARBAGE",
        "DIYPG-KEYPAIR 1\nPUB -11 ca1\nPRIV ac1 ca1\n",
        "DIYPG-KEYPAIR 1\nPUB 10000000000000000 ca1\nPRIV ac1 ca1\n"
    };
    for (size_t i = 0; i < sizeof bad_files / sizeof bad_files[0]; i++) {
        loaded = known_keys;
        VERIF(writeFile("bad.key", bad_files[i], strlen(bad_files[i])));
        VERIF(load_keypair("bad.key", &loaded) == -1);
        VERIF(sameKeys(&loaded, &known_keys));
    }
    keyPair_t invalid = {{1, 1}, {1, 1}};
    VERIF(writeFile("preserve.key", "CONSERVER", 9));
    VERIF(save_keypair("preserve.key", &invalid) == -1);
    VERIF(fileEquals("preserve.key", "CONSERVER", 9));
    VERIF(load_keypair(NULL, &loaded) == -1);
    VERIF(load_keypair("valid.key", NULL) == -1);
    VERIF(save_keypair("valid.key", NULL) == -1);

    const uint64_t limits[] = {0, 17, 18, 19, 65537, UINT64_MAX};
    for (size_t i = 0; i < sizeof limits / sizeof limits[0]; i++) {
        loaded = known_keys;
        VERIF(gen_keypair(&loaded, limits[i]) == -1);
        VERIF(sameKeys(&loaded, &known_keys));
    }
    VERIF(gen_keypair(NULL, 10000) == -1);
    for (unsigned int i = 0; i < 20; i++) {
        VERIF(gen_keypair(&loaded, 20) == 0);
        VERIF(keypair_valide(&loaded));
    }
    VERIF(gen_keypair(&loaded, 65536) == 0);
    VERIF(keypair_valide(&loaded));
}

static void testArrays(void) {
    uint8_t bytes[256];
    for (size_t i = 0; i < sizeof bytes; i++) bytes[i] = (uint8_t)i;
    size_t encoded_len = 0, decoded_len = 0;
    uint8_t *cipher = encryptByteArray(bytes, sizeof bytes, &known_keys.pubKey, &encoded_len);
    VERIF(cipher && encoded_len == 2048);
    if (cipher) {
        VERIF(cipher[65 * 8] == 0xe6 && cipher[65 * 8 + 1] == 0x0a);
        uint8_t *clear = decryptByteArray(cipher, encoded_len, &known_keys.privKey, &decoded_len);
        VERIF(clear && decoded_len == sizeof bytes && memcmp(clear, bytes, sizeof bytes) == 0);
        free(clear);
    }
    free(cipher);
    cipher = encryptByteArray(NULL, 0, &known_keys.pubKey, &encoded_len);
    VERIF(cipher && encoded_len == 0);
    free(cipher);
    cipher = encryptByteArray(bytes, SIZE_MAX, &known_keys.pubKey, &encoded_len);
    VERIF(cipher == NULL && encoded_len == 0);
    cipher = decryptByteArray(bytes, 7, &known_keys.privKey, &decoded_len);
    VERIF(cipher == NULL && decoded_len == 0);
    VERIF(encryptByteArray(bytes, 1, &known_keys.pubKey, NULL) == NULL);
}

static void testFiles(void) {
    const size_t sizes[] = {0, 1, 2, 3, 4, 5, 255, 256, 4095, 4096, 4097, 100003};
    unsigned char *data = malloc(100003);
    VERIF(data != NULL);
    if (!data) return;
    for (size_t i = 0; i < 100003; i++) data[i] = (unsigned char)(i * 31 + 7);
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        size_t n = sizes[i];
        VERIF(writeFile("source.bin", data, n));
        VERIF(encryptFile("source.bin", "cipher.bin", &known_keys.pubKey) == 1);
        VERIF(fileSize("cipher.bin") == (long)(8 * n));
        VERIF(file_to_base64("cipher.bin", "cipher.b64") == 0);
        VERIF(fileSize("cipher.b64") == (long)(4 * ((8 * n + 2) / 3)));
        VERIF(base64_to_file("cipher.b64", "recup.bin") == 0);
        VERIF(decryptFile("recup.bin", "return.bin", &known_keys.privKey) == 1);
        VERIF(fileEquals("return.bin", data, n));
    }
    free(data);

    VERIF(writeFile("same.bin", "ABC", 3));
    VERIF(encryptFile("same.bin", "same.bin", &known_keys.pubKey) == 1);
    VERIF(decryptFile("same.bin", "same.bin", &known_keys.privKey) == 1);
    VERIF(fileEquals("same.bin", "ABC", 3));
    VERIF(writeFile("preserve.bin", "CONSERVER", 9));
    VERIF(encryptFile("absent/source.bin", "preserve.bin", &known_keys.pubKey) == 0);
    VERIF(fileEquals("preserve.bin", "CONSERVER", 9));
    VERIF(writeFile("bad.bin", "1234567", 7));
    VERIF(decryptFile("bad.bin", "preserve.bin", &known_keys.privKey) == 0);
    VERIF(fileEquals("preserve.bin", "CONSERVER", 9));
    VERIF(writeFile("bad.b64", "!!!!", 4));
    VERIF(base64_to_file("bad.b64", "preserve.bin") == -1);
    VERIF(fileEquals("preserve.bin", "CONSERVER", 9));
    const char wrapped[] = " Q U\r\nJ\tD \n";
    VERIF(writeFile("wrapped.b64", wrapped, sizeof wrapped - 1));
    VERIF(base64_to_file("wrapped.b64", "unwrapped.bin") == 0);
    VERIF(fileEquals("unwrapped.bin", "ABC", 3));
}

static void testMath(void) {
    VERIF(premier(0) == 0 && premier(1) == 0 && premier(2) == 1);
    VERIF(rabin(2, 1) == 0 && rabin(2, 2) == 1);
    uint64_t factors[8] = {99};
    VERIF(decompose(factors, 0) == 0 && factors[0] == 99);
    VERIF(pgcdFast(48, 18) == 6);
    errno = 0;
    VERIF(random_uint(17, 17) == 17 && errno == EINVAL);
    VERIF(puissance_mod_n(123, 0, 1) == 0);
    VERIF(puissance_mod_n(123, 0, 3233) == 1);
    VERIF(puissance_mod_n(UINT64_MAX, 17, 3233) < 3233);
    int high_value = 0;
    for (int i = 0; i < 1000; i++) {
        uint64_t n = random_uint(17, 5000000);
        VERIF(n >= 17 && n < 5000000);
        if (n > 65536) high_value = 1;
    }
    VERIF(high_value);

    // Au-dessus de 2^32, une paire peut encore reussir sans donner de garantie generale.
    for (unsigned int byte = 0; byte < 256; byte++) {
        uint64_t cipher = puissance_mod_n(byte, 5, UINT64_C(4295229083));
        VERIF(puissance_mod_n(cipher, UINT64_C(2577058805), UINT64_C(4295229083)) == byte);
    }
    // Exemple deterministe du debordement conserve pour l'etude MAX_PRIME.
    VERIF(puissance_mod_n(UINT64_C(4294967296), 2, UINT64_C(4294967297)) != 1);
}

int main(void) {
    initialiser_console_utf8();
    srand(20261015);
    init_log();
    testBase64();
    testKeys();
    testArrays();
    testFiles();
    testMath();
    base64_cleanup();
    close_log();
    return bilan_final("Phase 1 - regressions");
}
