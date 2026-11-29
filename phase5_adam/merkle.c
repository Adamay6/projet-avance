#include <stdlib.h>
#include <string.h>
#include "merkle.h"

static void merkle_parent(const uint8_t *gauche, const uint8_t *droite, uint8_t *parent)
{
    char texte[2 * (DIGEST_HEX_TAILLE - 1) + 1];
    digest_vers_hex(gauche, texte);
    digest_vers_hex(droite, texte + DIGEST_HEX_TAILLE - 1);
    digest_octets((const uint8_t *)texte, sizeof texte - 1, parent);
}

int merkle_racine(const uint8_t *feuilles, size_t nombre, uint8_t racine[DIGEST_TAILLE])
{
    if (feuilles == NULL || racine == NULL || nombre == 0 || nombre > SIZE_MAX / DIGEST_TAILLE)
        return MERKLE_ERREUR_PARAMETRE;
    if (nombre == 1) {
        memmove(racine, feuilles, DIGEST_TAILLE);
        return MERKLE_SUCCES;
    }

    uint8_t (*niveau)[DIGEST_TAILLE] = malloc(nombre * DIGEST_TAILLE);
    if (niveau == NULL) return MERKLE_ERREUR_MEMOIRE;
    memcpy(niveau, feuilles, nombre * DIGEST_TAILLE);
    while (nombre > 1) {
        for (size_t i = 0; i < nombre; i += 2) {
            /* Au dernier nœud d'un niveau impair, on reprend le même hash à droite. */
            size_t droite = i + 1 < nombre ? i + 1 : i;
            merkle_parent(niveau[i], niveau[droite], niveau[i / 2]);
        }
        nombre = (nombre + 1) / 2;
    }
    memcpy(racine, niveau[0], DIGEST_TAILLE);
    free(niveau);
    return MERKLE_SUCCES;
}
