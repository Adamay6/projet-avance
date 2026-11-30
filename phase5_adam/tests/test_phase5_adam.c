/// \file test_phase5_adam.c
/// \brief Tests de la phase 5 : racines de Merkle et file des requêtes.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <string.h>
#include "../file_requetes.h"
#include "../merkle.h"
#include "../../tests/bilan.h"   /* format commun des tests */


static void tester_merkle(void)
{
    const uint8_t lettres[] = "abcde";
    uint8_t feuilles[5 * DIGEST_TAILLE], racine[DIGEST_TAILLE] = {0};
    char hex[DIGEST_HEX_TAILLE];
    const struct { size_t nombre; const char *racine; } cas[] = {
        {1, "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"},
        {2, "62af5c3cb8da3e4f25061e829ebeea5c7513c54949115b1acc225930a90154da"},
        {3, "0bdf27bf7ec894ca7cadfe491ec1a3ece840f117989e8c5e9bd7086467bf6c38"},
        {5, "3615e586768e706351e326736e446554c49123d0e24c169d3ecf9b791a82636b"}
    };
    for (size_t i = 0; i < sizeof lettres - 1; i++)
        digest_octets(lettres + i, 1, feuilles + i * DIGEST_TAILLE);
    for (size_t i = 0; i < sizeof cas / sizeof cas[0]; i++) {
        VERIF(merkle_racine(feuilles, cas[i].nombre, racine) == MERKLE_SUCCES);
        digest_vers_hex(racine, hex);
        VERIF(strcmp(hex, cas[i].racine) == 0);
    }
    VERIF(merkle_racine(feuilles, 0, racine) == MERKLE_ERREUR_PARAMETRE);
    VERIF(merkle_racine(feuilles, SIZE_MAX, racine) == MERKLE_ERREUR_PARAMETRE);
    digest_vers_hex(racine, hex);
    VERIF(strcmp(hex, cas[3].racine) == 0);
    feuilles[2 * DIGEST_TAILLE] ^= 1;
    VERIF(merkle_racine(feuilles, 5, racine) == MERKLE_SUCCES);
    digest_vers_hex(racine, hex);
    VERIF(strcmp(hex, cas[3].racine) != 0);
}

static bool ecrire(const char *chemin, const char *contenu, size_t taille)
{
    FILE *f = fopen(chemin, "wb");
    if (f == NULL) return false;
    bool ok = fwrite(contenu, 1, taille, f) == taille;
    return fclose(f) == 0 && ok;
}

static void tester_lecture(const char *ligne)
{
    certif_demande_t demande = {0};
    VERIF(certif_lire_ligne(ligne, &demande) == 1);
    VERIF(demande.date == 100 && strcmp(demande.id, "perso") == 0);
    char modifiee[CERTIF_LIGNE_MAX];
    snprintf(modifiee, sizeof modifiee, "%s", ligne);
    modifiee[4] = '2';
    VERIF(!certif_lire_ligne(modifiee, &demande) && demande.date == 100);

    const char *invalides[] = {
        "NCK 9223372036854775808 perso crypt 10001 100040003",
        "NCK 100 perso crypt 10001 10000000000000000",
        "NSK 100 perso crypt 10001 100040003",
        "NCK 100 contact/clef crypt 10001 100040003"
    };
    for (size_t i = 0; i < sizeof invalides / sizeof invalides[0]; i++) {
        uint8_t hash[DIGEST_TAILLE];
        char hex[DIGEST_HEX_TAILLE];
        digest_octets((const uint8_t *)invalides[i], strlen(invalides[i]), hash);
        digest_vers_hex(hash, hex);
        snprintf(modifiee, sizeof modifiee, "%s %s", invalides[i], hex);
        VERIF(!certif_lire_ligne(modifiee, &demande));
    }
}

static void tester_file(void)
{
    entree_clef_t clefs[] = {
        {.id = "perso", .type = CLEF_CRYPT, .pub = {65537, UINT64_C(4295229443)}},
        {.id = "signe", .type = CLEF_SIGN, .pub = {65537, UINT64_C(4296409193)}}
    };
    table_clefs_t table = {clefs, 2, 2, NULL};
    file_requetes_t file = {0};
    const char *chemin = "requetes_phase5.txt";
    remove(chemin);
    VERIF(file_requetes_consulter(&file) == NULL && !file_requetes_retirer(&file));
    for (size_t i = 0; i < 4; i++) {
        certif_action_t action = i < 2 ? CERTIF_DECLARATION : CERTIF_REVOCATION;
        VERIF(certif_requete(&table, clefs[i % 2].id, action, chemin, (time_t)(100 + i), NULL) == 0);
    }
    size_t numero = 99;
    VERIF(file_requetes_charger(&file, chemin, &numero) == 0 && numero == 0);
    VERIF(file_requetes_charger(&file, chemin, NULL) == 0);

    char ligne[CERTIF_LIGNE_MAX] = "";
    FILE *f = fopen(chemin, "r");
    VERIF(f != NULL);
    if (f != NULL) {
        VERIF(fgets(ligne, sizeof ligne, f) != NULL);
        VERIF(fclose(f) == 0);
    }
    ligne[strcspn(ligne, "\n")] = '\0';
    tester_lecture(ligne);
    char contenu[2 * CERTIF_LIGNE_MAX];
    int taille = snprintf(contenu, sizeof contenu, "%s\r\n%s\r\n", ligne, "ligne invalide");
    VERIF(taille > 0 && ecrire("invalide_phase5.txt", contenu, (size_t)taille));
    VERIF(file_requetes_charger(&file, "invalide_phase5.txt", &numero) == FILE_REQUETES_ERREUR_FORMAT &&
          numero == 2);
    memset(contenu, 'x', sizeof contenu);
    VERIF(ecrire("invalide_phase5.txt", contenu, sizeof contenu));
    VERIF(file_requetes_charger(&file, "invalide_phase5.txt", &numero) == FILE_REQUETES_ERREUR_FORMAT &&
          numero == 1);
    VERIF(ecrire("invalide_phase5.txt", "\0", 1));
    VERIF(file_requetes_charger(&file, "invalide_phase5.txt", &numero) == FILE_REQUETES_ERREUR_FORMAT &&
          numero == 1);

    for (size_t i = 0; i < 4; i++) {
        const certif_demande_t *d = file_requetes_consulter(&file);
        VERIF(d != NULL && d->date == (int64_t)(100 + i) && d->type == clefs[i % 2].type &&
              strcmp(d->id, clefs[i % 2].id) == 0 && d->publique.N == clefs[i % 2].pub.N &&
              d->action == (i < 2 ? CERTIF_DECLARATION : CERTIF_REVOCATION));
        VERIF(file_requetes_retirer(&file));
    }
    VERIF(file_requetes_consulter(&file) == NULL && !file_requetes_retirer(&file));
    VERIF(ecrire("reprise_phase5.txt", ligne, strlen(ligne)));
    VERIF(file_requetes_charger(&file, "reprise_phase5.txt", NULL) == 0);
    const certif_demande_t *d = file_requetes_consulter(&file);
    VERIF(d != NULL && d->date == 100);
    VERIF(ecrire("reprise_phase5.txt", "", 0));
    VERIF(file_requetes_charger(&file, "reprise_phase5.txt", NULL) == 0);
    VERIF(file_requetes_consulter(&file) == NULL);
    file_requetes_liberer(&file);
}

int main(void)
{
    tester_merkle();
    tester_file();
    return bilan_final("Phase 5 - Merkle et file des requetes");
}
