#ifndef MERKLE_ADAM_H
#define MERKLE_ADAM_H

#include "../phase4_digest/digest.h"

typedef enum {
    MERKLE_SUCCES = 0,
    MERKLE_ERREUR_PARAMETRE = -1,
    MERKLE_ERREUR_MEMOIRE = -2
} merkle_resultat_t;

/* Les feuilles sont les empreintes SHA-256 de 32 octets, dans l'ordre des transactions.
 * Pour chaque paire, on hache les deux empreintes en hexadécimal minuscule, sans séparateur.
 * Une feuille seule est sa propre racine. La liste vide n'a pas de racine. */
int merkle_racine(const uint8_t *feuilles, size_t nombre, uint8_t racine[DIGEST_TAILLE]);

#endif
