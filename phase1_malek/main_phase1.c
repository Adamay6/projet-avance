/// \file main_phase1.c
/// \brief Programme test_phase1 : démonstration commune de la phase 1 (clefs, fichiers, Base64) et tests des modules.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <stdlib.h>
#include "../phase1_nada/rsa_common_header.h"
#include "phase1.h"
#include "../phase1_adam/tests_chiffrement.h"
#include "../console_utf8.h"
#include "../tests/bilan.h"   /* format commun des tests */

#define NOM_BILAN "Phase 1 - main commun"

static int sameFile(const char *first, const char *second) {
    FILE *f1 = fopen(first, "rb");
    FILE *f2 = fopen(second, "rb");
    if (!f1 || !f2) {
        if (f1) fclose(f1);
        if (f2) fclose(f2);
        return 0;
    }
    int a, b, identical = 1;
    do {
        a = fgetc(f1);
        b = fgetc(f2);
        if (a != b) identical = 0;
    } while (identical && a != EOF);
    if (ferror(f1) || ferror(f2)) identical = 0;
    if (fclose(f1) != 0) identical = 0;
    if (fclose(f2) != 0) identical = 0;
    return identical;
}

int main(void) {
    initialiser_console_utf8();
    init_log();
    srand((unsigned)time(NULL));
    uint64_t max_prime = MAX_PRIME;
    keyPair_t kp;

    // 1. Generation des cles avec Rabin
    printf("=== 1. Generation des cles ===\n");
    if (!VERIF(gen_keypair(&kp, max_prime) == 0)) {
        close_log();
        return bilan_final(NOM_BILAN);
    }
    printKeyHex(&kp.pubKey, "Publique");
    printKeyHex(&kp.privKey, "Privee");

    // 2. Sauvegarde et chargement
    printf("=== 2. Sauvegarde et chargement des cles ===\n");
    keyPair_t kp_loaded;
    VERIF(saveKeyPair("keys_test.txt", &kp));
    if (VERIF(loadKeyPair("keys_test.txt", &kp_loaded))) {
        printKeyHex(&kp_loaded.pubKey, "Chargee Publique");
        VERIF(kp_loaded.pubKey.E == kp.pubKey.E && kp_loaded.pubKey.N == kp.pubKey.N &&
              kp_loaded.privKey.E == kp.privKey.E && kp_loaded.privKey.N == kp.privKey.N);
    }

    // 3. Chiffrement / dechiffrement de fichiers
    printf("=== 3. Chiffrement et dechiffrement de fichiers ===\n");
    FILE *f = fopen("msg_clair.txt", "w");
    if (!VERIF(f != NULL)) {
        close_log();
        return bilan_final(NOM_BILAN);
    }
    int write_error = fprintf(f, "Bonjour, ceci est un test secret pour la phase 1 !") < 0;
    if (fclose(f) != 0) write_error = 1;
    if (!VERIF(!write_error)) {
        close_log();
        return bilan_final(NOM_BILAN);
    }
    VERIF(encryptFile("msg_clair.txt", "msg_chiffre.txt", &kp.pubKey));
    VERIF(decryptFile("msg_chiffre.txt", "msg_dechiffre.txt", &kp.privKey));
    VERIF(sameFile("msg_clair.txt", "msg_dechiffre.txt"));

    // 4. Base64 du chiffre
    printf("=== 4. Conversion Base64 ===\n");
    VERIF(file_to_base64("msg_chiffre.txt", "msg_chiffre.b64") == 0);
    VERIF(base64_to_file("msg_chiffre.b64", "msg_recup.bin") == 0);
    VERIF(sameFile("msg_chiffre.txt", "msg_recup.bin"));

    // 5. Tests des modules : chacun affiche son propre bilan
    printf("=== 5. Tests des modules ===\n");
    VERIF(tester_chiffrement_adam(".") == 0);
    VERIF(test_base64() == 1);

    base64_cleanup();
    close_log();
    return bilan_final(NOM_BILAN);
}
