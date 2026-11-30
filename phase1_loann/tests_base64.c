/// \file tests_base64.c
/// \brief Tests de la phase 1.3 : Base64 des tableaux et des fichiers.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include "../phase1_nada/rsa_common_header.h"
#include "../phase1_nada/phase1/phase1.h"
#include "base64.h"
#include "../tests/bilan.h"   /* format commun des tests */

static int test_type(const void *data, size_t size) {
    size_t encoded_len = 0, decoded_len = 0;
    char *encoded = base64_encode(data, size, &encoded_len);
    unsigned char *decoded = encoded ? base64_decode(encoded, encoded_len, &decoded_len) : NULL;
    int identical = decoded && decoded_len == size && memcmp(data, decoded, size) == 0;
    free(encoded);
    free(decoded);
    return identical;
}

int test_base64(void) {
    // --- TEST 1 : exemple du sujet, echo -n 'Hi!' | base64 donne SGkh ---
    const char *test_hi = "Hi!";
    size_t out_len = 0;
    char *encoded_hi = base64_encode((const unsigned char *)test_hi, strlen(test_hi), &out_len);
    VERIF(encoded_hi != NULL && strcmp(encoded_hi, "SGkh") == 0 && out_len == 4);
    free(encoded_hi);

    // --- TEST 2 : aller-retour de types varies (uint32, uint64, clefs) ---
    uint32_t val32 = 0x12345678;
    uint64_t val64 = 0x123456789ABCDEF0ULL;
    rsaKey_t key = {.E = 65537, .N = 8990393};
    size_t dec_len = 0;
    char *enc_key = base64_encode((const unsigned char *)&key, sizeof(rsaKey_t), &out_len);
    rsaKey_t *dec_key = enc_key ? (rsaKey_t *)base64_decode(enc_key, out_len, &dec_len) : NULL;
    VERIF(test_type(&val32, sizeof val32));
    VERIF(test_type(&val64, sizeof val64));
    VERIF(dec_key != NULL && dec_len == sizeof key && dec_key->E == key.E && dec_key->N == key.N);
    free(enc_key);
    free(dec_key);

    // --- TEST 3 : fichier binaire -> Base64 -> fichier binaire ---
    // test_out.b64 est ensuite compare a la commande base64 (make test-reference, tester.py).
    const char *f_in = "test_source.bin";
    const char *f_b64 = "test_out.b64";
    const char *f_res = "test_restored.bin";
    FILE *f = fopen(f_in, "wb");
    if (!VERIF(f != NULL)) return bilan_final("Phase 1 - Base64") == EXIT_SUCCESS;
    uint8_t dummy_data[256];
    for (int i = 0; i < 256; i++) dummy_data[i] = (uint8_t)i;
    int write_error = fwrite(dummy_data, 1, 256, f) != 256;
    if (fclose(f) != 0) write_error = 1;
    VERIF(!write_error);
    VERIF(file_to_base64(f_in, f_b64) == 0);
    VERIF(base64_to_file(f_b64, f_res) == 0);

    // Integrite binaire : les 256 octets et rien de plus
    FILE *f1 = fopen(f_in, "rb");
    FILE *f2 = fopen(f_res, "rb");
    int identical = f1 != NULL && f2 != NULL;
    for (int i = 0; identical && i < 256; i++)
        if (fgetc(f1) != fgetc(f2)) identical = 0;
    if (identical && (fgetc(f1) != EOF || fgetc(f2) != EOF || ferror(f1) || ferror(f2))) identical = 0;
    if (f1 != NULL && fclose(f1) != 0) identical = 0;
    if (f2 != NULL && fclose(f2) != 0) identical = 0;
    VERIF(identical);

    return bilan_final("Phase 1 - Base64") == EXIT_SUCCESS;
}
