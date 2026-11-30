/// \file main_registre.c
/// \author Nada ARABA
/// \brief Phase 5 : programme du registre (sujet : « faire un main qui gere la boucle principale »).
///
///     diypg_registre [registre [journal]]
///     registre : fichier du registre (diypg_registre.txt par defaut), cree s'il n'existe pas ;
///     journal  : requetes ecrites par certify / revoke (diypg_requetes.txt par defaut).
/// Le menu peut aussi etre ouvert depuis l'interprete diypg avec la commande registre.
#include <stdio.h>
#include <stdlib.h>
#include "menu_registre.h"
#include "../phase1_nada/phase1/phase1.h"   /* init_log, close_log */
#include "../console_utf8.h"

int main(int argc, char **argv) {
    registre_t reg;
    if (argc > 3) {
        fprintf(stderr, "Usage : %s [registre [journal]]\n", argv[0]);
        return EXIT_FAILURE;
    }
    const char *fichier = argc > 1 ? argv[1] : REG_FICHIER;
    const char *journal = argc > 2 ? argv[2] : "diypg_requetes.txt";
    initialiser_console_utf8();
    init_log();
    int res = registre_initialiser(&reg, BC_DIFFICULTE, 0);
    if (res == BC_SUCCES) res = registre_ouvrir(&reg, fichier, stdout);
    if (res == BC_SUCCES) res = registre_menu(&reg, fichier, journal, stdin, stdout);
    else fprintf(stderr, "Erreur : %s\n", bc_message(res));
    registre_liberer(&reg);
    close_log();
    return res == BC_SUCCES ? EXIT_SUCCESS : EXIT_FAILURE;
}
