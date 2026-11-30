/// \file bilan.h
/// \brief Format commun des tests DIYPG.
///
/// Tous les programmes de test comptent leurs controles de la meme facon :
///   - un echec affiche une ligne "ECHEC <fichier>:<ligne> : <condition>" sur la sortie d'erreur ;
///   - le programme se termine par une seule ligne "BILAN <phase> - <module> : <n> verifications,
///     <m> echecs." sur la sortie standard, et renvoie EXIT_SUCCESS seulement si aucun controle n'echoue ;
///   - pas de ligne "OK" au fil de l'eau ; les programmes qui servent aussi de demonstration
///     peuvent afficher des titres de section "=== ... ===".
/// Le lanceur Python relit les lignes BILAN et affiche le recapitulatif de tous les programmes.
///
/// Chaque fichier source qui inclut cet en-tete a ses propres compteurs : un programme compose de
/// plusieurs modules de test affiche un bilan par module.
#ifndef BILAN_TESTS_H
#define BILAN_TESTS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned verifications;
    unsigned echecs;
} bilan_tests_t;

static bilan_tests_t bilan_tests;

/* Nom du fichier sans son dossier (les lanceurs compilent avec des chemins absolus). */
static inline const char *bilan_nom_court(const char *chemin) {
    const char *nom = chemin;
    for (const char *p = chemin; *p != '\0'; p++)
        if (*p == '/' || *p == '\\') nom = p + 1;
    return nom;
}

/* Compte un controle ; affiche l'echec s'il y en a un. Renvoie 1 si le controle reussit. */
static inline int bilan_verifier(int reussi, const char *condition, const char *fichier, int ligne) {
    ++bilan_tests.verifications;
    if (!reussi) {
        ++bilan_tests.echecs;
        fprintf(stderr, "ECHEC %s:%d : %s\n", bilan_nom_court(fichier), ligne, condition);
    }
    return reussi;
}

/* VERIF(condition) s'utilise comme une instruction ou dans un test : if (!VERIF(f != NULL)) return ... */
#define VERIF(condition) bilan_verifier((condition) ? 1 : 0, #condition, __FILE__, __LINE__)

/* Affiche la ligne de bilan et renvoie le code de sortie du programme. */
static inline int bilan_final(const char *nom) {
    printf("BILAN %s : %u verifications, %u echecs.\n", nom, bilan_tests.verifications, bilan_tests.echecs);
    fflush(stdout);
    return bilan_tests.echecs == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

#endif
