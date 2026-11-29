/// \file certification.c
/// \author Nada ARABA
#include <stdio.h>
#include <string.h>
#include <inttypes.h>
#include <errno.h>
#include "certification.h"
#include "../phase1_adam/chiffrement.h"   /* codes RSA_* */
#include "../phase3_interprete/table_clefs.h"

const char *certif_code(certif_action_t action, type_clef_t type) {
    if (action == CERTIF_REVOCATION) return type == CLEF_SIGN ? "RSK" : "RCK";
    return type == CLEF_SIGN ? "NSK" : "NCK";
}

/* Digest hexadecimal des n premiers caracteres de la ligne. */
static void digest_texte(const char *texte, size_t n, char hex[DIGEST_HEX_TAILLE]) {
    uint8_t digest[DIGEST_TAILLE];
    digest_octets((const uint8_t *)texte, n, digest);
    digest_vers_hex(digest, hex);
}

int certif_requete(const table_clefs_t *table, const char *keyid, certif_action_t action,
                   const char *fichier, time_t date, const char **code) {
    char ligne[CERTIF_LIGNE_MAX], hex[DIGEST_HEX_TAILLE];
    if (table == NULL || keyid == NULL || fichier == NULL || fichier[0] == '\0' ||
        (action != CERTIF_DECLARATION && action != CERTIF_REVOCATION)) return RSA_ERREUR_PARAMETRE;
    const entree_clef_t *e = table_chercher(table, keyid);   /* clefs de l'utilisateur seulement */
    if (e == NULL) return CMD_ERREUR_ID_INCONNU;
    const char *c = certif_code(action, e->type);
    int n = snprintf(ligne, sizeof ligne, "%s %lld %s %s %" PRIx64 " %" PRIx64, c, (long long)date, e->id,
                     e->type == CLEF_SIGN ? "sign" : "crypt", e->pub.E, e->pub.N);
    if (n < 0 || (size_t)n >= sizeof ligne) return RSA_ERREUR_PARAMETRE;
    digest_texte(ligne, (size_t)n, hex);

    FILE *f = fopen(fichier, "a");   /* file d'attente : les requetes s'ajoutent a la fin */
    if (f == NULL) return RSA_ERREUR_FICHIER;
    int ok = fprintf(f, "%s %s\n", ligne, hex) >= 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) return RSA_ERREUR_FICHIER;
    if (code != NULL) *code = c;
    return CMD_SUCCES;
}

static int lire_hex(const char *texte, uint64_t *valeur) {
    if (*texte == '\0' || texte[strspn(texte, "0123456789abcdefABCDEF")] != '\0') return 0;
    errno = 0;
    uintmax_t nombre = strtoumax(texte, NULL, 16);
    if (errno == ERANGE || nombre > UINT64_MAX) return 0;
    *valeur = (uint64_t)nombre;
    return 1;
}

int certif_lire_ligne(const char *ligne, certif_demande_t *demande) {
    if (ligne == NULL) return 0;
    size_t taille = strlen(ligne);
    if (taille > 0 && ligne[taille - 1] == '\n') taille--;
    if (taille > 0 && ligne[taille - 1] == '\r') taille--;
    if (taille < DIGEST_HEX_TAILLE || taille >= CERTIF_LIGNE_MAX) return 0;

    char texte[CERTIF_LIGNE_MAX];
    memcpy(texte, ligne, taille);
    texte[taille] = '\0';
    char *champs[7], *debut = texte;
    for (size_t i = 0; i < 6; i++) {
        char *espace = strchr(debut, ' ');
        if (espace == NULL || espace == debut) return 0;
        champs[i] = debut;
        *espace = '\0';
        debut = espace + 1;
    }
    champs[6] = debut;

    certif_demande_t lue = {0};
    if (strcmp(champs[3], "sign") == 0) lue.type = CLEF_SIGN;
    else if (strcmp(champs[3], "crypt") == 0) lue.type = CLEF_CRYPT;
    else return 0;
    if (strcmp(champs[0], certif_code(CERTIF_DECLARATION, lue.type)) == 0) lue.action = CERTIF_DECLARATION;
    else if (strcmp(champs[0], certif_code(CERTIF_REVOCATION, lue.type)) == 0) lue.action = CERTIF_REVOCATION;
    else return 0;

    const char *chiffres = champs[1] + (champs[1][0] == '-');
    if (*chiffres == '\0' || chiffres[strspn(chiffres, "0123456789")] != '\0') return 0;
    errno = 0;
    intmax_t date = strtoimax(champs[1], NULL, 10);
    if (errno == ERANGE || date < INT64_MIN || date > INT64_MAX ||
        !table_identifiant_valide(champs[2]) ||
        !lire_hex(champs[4], &lue.publique.E) || !lire_hex(champs[5], &lue.publique.N)) return 0;

    digest_texte(ligne, (size_t)(champs[6] - texte) - 1u, lue.digest);
    if (strcmp(champs[6], lue.digest) != 0) return 0;
    lue.date = (int64_t)date;
    strcpy(lue.id, champs[2]);
    if (demande != NULL) *demande = lue;
    return 1;
}

int certif_verifier_ligne(const char *ligne) {
    return certif_lire_ligne(ligne, NULL);
}
