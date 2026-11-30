/// \file test_signatures.c
/// \brief Tests de la phase 4 : signtext et verifysign, avec des valeurs de référence.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../phase1_adam/chiffrement.h"
#include "../../phase1_loann/base64.h"
#include "../../phase3_interprete/interprete.h"
#include "../../tests/bilan.h"   /* format commun des tests */



static const entree_clef_t clef_sign = {
    .id = "signataire", .type = CLEF_SIGN, .a_priv = true,
    .pub = { .E = 65537, .N = UINT64_C(1000000016000000063) },
    .priv = { .E = UINT64_C(648946405777194593), .N = UINT64_C(1000000016000000063) }
};
static const entree_clef_t clef_crypt = {
    .id = "perso", .type = CLEF_CRYPT, .a_priv = true,
    .pub = { .E = 65537, .N = UINT64_C(1000000120000002871) },
    .priv = { .E = UINT64_C(195797816716908545), .N = UINT64_C(1000000120000002871) }
};
static const entree_clef_t autre_crypt = {
    .id = "autre", .type = CLEF_CRYPT, .a_priv = true,
    .pub = { .E = 65537, .N = UINT64_C(1000000190000009021) },
    .priv = { .E = UINT64_C(676701837704081537), .N = UINT64_C(1000000190000009021) }
};

/* Références calculées avec hashlib et pow en Python. */
static const char signature_simple[] =
    "nN3GosIqXgEa1IKpLKt2DeJ9AMQZYhYAuBJUnJ5Nugs5qdQAUJVABZCPlv5LcuoHoLZ9r+LPBANmVczqrT0iCg==";
static const char signature_chiffree[] =
    "MmfX1mggAAN1c11qIED3C1Yq7ckSpgYMwJnnRHMB0w0UeTYrBJWBAnfml9Yu9PQApvSy2ueUZApTuKsKGvi+"
    "Bq6dsG+0YycFBwNZKbVXewJ+hPEsKbCLDKLpzCxDe+gMBpSDX+6D1QDBileM4VqjDNo6gHH7KDUD9j4vCCXytgg=";

static int commande(interprete_t *it, FILE *sortie, const char *texte) {
    char ligne[160];
    snprintf(ligne, sizeof ligne, "%s", texte);
    return interprete_ligne(it, ligne, stdin, sortie);
}

static bool ecrire(const char *chemin, const void *donnees, size_t taille) {
    FILE *f = fopen(chemin, "wb");
    if (f == NULL) return false;
    bool ok = fwrite(donnees, 1, taille, f) == taille;
    return fclose(f) == 0 && ok;
}

static bool fichier_egal(const char *chemin, const void *attendu, size_t taille) {
    char contenu[256];
    FILE *f = fopen(chemin, "rb");
    if (f == NULL) return false;
    size_t lus = fread(contenu, 1, sizeof contenu, f);
    bool ok = !ferror(f) && lus == taille && memcmp(contenu, attendu, taille) == 0;
    return fclose(f) == 0 && ok;
}

static void test_signatures(FILE *sortie) {
    interprete_t alice, bob;
    interprete_initialiser(&alice);
    interprete_initialiser(&bob);
    VERIF(table_ajouter(&alice.table, &clef_sign) == CMD_SUCCES);
    VERIF(table_ajouter(&bob.table, &clef_crypt) == CMD_SUCCES);
    VERIF(table_ajouter(&bob.table, &autre_crypt) == CMD_SUCCES);
    entree_clef_t autre_sign = autre_crypt;
    strcpy(autre_sign.id, "autre_sign");
    autre_sign.type = CLEF_SIGN;
    VERIF(table_ajouter(&bob.table, &autre_sign) == CMD_SUCCES);
    VERIF(contacts_ajouter(&alice.contacts, "bob", "", "", "") == CONTACTS_SUCCES);
    VERIF(contacts_ajouter(&bob.contacts, "alice", "", "", "") == CONTACTS_SUCCES);
    VERIF(contacts_ajouter_cle(&alice.contacts, "bob", "perso", CONTACT_CRYPT, &clef_crypt.pub) == CONTACTS_SUCCES);
    VERIF(contacts_ajouter_cle(&bob.contacts, "alice", "signataire", CONTACT_SIGN, &clef_sign.pub) == CONTACTS_SUCCES);

    const uint8_t donnees[] = { 0, 128, 255, 13, 10 };
    remove("simple.b64");
    remove("chiffree.b64");
    remove("vide.b64");
    remove("fichier_chiffre.b64");
    VERIF(ecrire("document.bin", donnees, sizeof donnees));
    VERIF(commande(&alice, sortie, "signtext document.bin signataire simple.b64") == CMD_SUCCES);
    VERIF(fichier_egal("simple.b64", signature_simple, sizeof signature_simple - 1));
    VERIF(commande(&bob, sortie, "verifysign document.bin simple.b64 alice/signataire") == CMD_SUCCES);
    VERIF(commande(&bob, sortie, "verifysign document.bin simple.b64 alice") == CMD_SUCCES);
    VERIF(commande(&alice, sortie, "signtext document.bin signataire chiffree.b64 bob/perso") == CMD_SUCCES);
    VERIF(fichier_egal("chiffree.b64", signature_chiffree, sizeof signature_chiffree - 1));
    VERIF(commande(&bob, sortie, "verifysign document.bin chiffree.b64 alice perso") == CMD_SUCCES);
    VERIF(commande(&bob, sortie, "verifysign document.bin chiffree.b64 alice autre") == CMD_ERREUR_SIGNATURE);
    VERIF(commande(&bob, sortie, "verifysign document.bin chiffree.b64 alice") == CMD_ERREUR_SIGNATURE);
    VERIF(commande(&bob, sortie, "verifysign document.bin simple.b64 alice perso") == CMD_ERREUR_SIGNATURE);
    VERIF(commande(&bob, sortie, "verifysign document.bin simple.b64 autre_sign") == CMD_ERREUR_SIGNATURE);

    VERIF(commande(&alice, sortie, "signtext document.bin signataire document.bin") == RSA_ERREUR_FICHIER);
    VERIF(fichier_egal("document.bin", donnees, sizeof donnees));
    VERIF(commande(&alice, sortie, "signtext document.bin signataire simple.b64") == RSA_ERREUR_FICHIER);
    VERIF(fichier_egal("simple.b64", signature_simple, sizeof signature_simple - 1));
    VERIF(commande(&bob, sortie, "signtext document.bin perso simple.b64") == CMD_ERREUR_TYPE);
    VERIF(commande(&bob, sortie, "signtext document.bin alice simple.b64") == CMD_ERREUR_PAS_DE_PRIVEE);
    VERIF(commande(&alice, sortie, "signtext document.bin signataire simple.b64 inconnu") == CMD_ERREUR_ID_INCONNU);
    VERIF(commande(&alice, sortie, "signtext document.bin signataire simple.b64 signataire") == CMD_ERREUR_TYPE);
    VERIF(commande(&alice, sortie, "verifysign document.bin chiffree.b64 signataire bob") == CMD_ERREUR_PAS_DE_PRIVEE);
    VERIF(commande(&bob, sortie, "verifysign document.bin simple.b64 perso") == CMD_ERREUR_TYPE);
    VERIF(commande(&bob, sortie, "verifysign document.bin simple.b64 inconnu") == CMD_ERREUR_ID_INCONNU);
    VERIF(commande(&bob, sortie, "verifysign document.bin alice") == CMD_ERREUR_SYNTAXE);
    VERIF(commande(&alice, sortie, "signtext absent.bin signataire simple.b64") == RSA_ERREUR_FICHIER);
    VERIF(commande(&bob, sortie, "verifysign absent.bin simple.b64 alice") == RSA_ERREUR_FICHIER);
    VERIF(commande(&bob, sortie, "verifysign document.bin absente.b64 alice") == RSA_ERREUR_FICHIER);

    char b64[sizeof signature_simple + 3];
    snprintf(b64, sizeof b64, " %s\r\n", signature_simple);
    VERIF(ecrire("autre.b64", b64, strlen(b64)));
    VERIF(commande(&bob, sortie, "verifysign document.bin autre.b64 alice") == CMD_SUCCES);
    strcpy(b64, signature_simple);
    b64[0] = 'A';
    VERIF(ecrire("autre.b64", b64, strlen(b64)));
    VERIF(commande(&bob, sortie, "verifysign document.bin autre.b64 alice") == CMD_ERREUR_SIGNATURE);
    b64[0] = '#';
    VERIF(ecrire("autre.b64", b64, strlen(b64)));
    VERIF(commande(&bob, sortie, "verifysign document.bin autre.b64 alice") == CMD_ERREUR_SIGNATURE);
    VERIF(ecrire("autre.b64", signature_simple, sizeof signature_simple - 5));
    VERIF(commande(&bob, sortie, "verifysign document.bin autre.b64 alice") == CMD_ERREUR_SIGNATURE);
    VERIF(ecrire("autre.b64", signature_simple, sizeof signature_simple));
    VERIF(commande(&bob, sortie, "verifysign document.bin autre.b64 alice") == CMD_ERREUR_SIGNATURE);

    VERIF(ecrire("modifie.bin", (const uint8_t[]){ 0, 128, 254, 13, 10 }, sizeof donnees));
    VERIF(commande(&bob, sortie, "verifysign modifie.bin simple.b64 alice") == CMD_ERREUR_SIGNATURE);
    VERIF(commande(&bob, sortie, "verifysign modifie.bin chiffree.b64 alice perso") == CMD_ERREUR_SIGNATURE);
    VERIF(ecrire("vide.bin", "", 0));
    VERIF(commande(&alice, sortie, "signtext vide.bin signataire vide.b64") == CMD_SUCCES);
    VERIF(commande(&bob, sortie, "verifysign vide.bin vide.b64 alice") == CMD_SUCCES);
    VERIF(commande(&alice, sortie, "crypt document.bin fichier_chiffre.bin bob") == CMD_SUCCES);
    VERIF(commande(&alice, sortie, "signtext fichier_chiffre.bin signataire fichier_chiffre.b64") == CMD_SUCCES);
    VERIF(commande(&bob, sortie, "verifysign fichier_chiffre.bin fichier_chiffre.b64 alice") == CMD_SUCCES);
    interprete_liberer(&alice);
    interprete_liberer(&bob);
}

int main(void) {
    FILE *sortie = tmpfile();
    if (sortie == NULL) return EXIT_FAILURE;
    test_signatures(sortie);
    rewind(sortie);
    char ligne[80];
    unsigned valides = 0;
    while (fgets(ligne, sizeof ligne, sortie) != NULL) {
        if (strcmp(ligne, "Signature valide.\n") == 0) valides++;
    }
    VERIF(valides == 6);
    VERIF(strcmp(interprete_message(CMD_ERREUR_SIGNATURE), "Signature invalide.") == 0);
    fclose(sortie);
    base64_cleanup();
    return bilan_final("Phase 4 - signtext, verifysign");
}
