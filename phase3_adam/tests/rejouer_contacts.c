/// \file rejouer_contacts.c
/// \brief Tests de la phase 3 : rejeu d'un scénario de commandes V2 sur l'annuaire, sans l'interprète.
///        Chaque commande du scénario est un contrôle.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include "../contacts.h"
#include "../../console_utf8.h"
#include "../../tests/bilan.h"   /* format commun des tests */

#define NOM_BILAN "Phase 3 - scenario des contacts"

int main(int argc, char **argv)
{
    annuaire_contacts_t annuaire = {NULL};
    FILE *entree;
    char ligne[256];
    initialiser_console_utf8();
    if (!VERIF(argc == 2 && (entree = fopen(argv[1], "rb")) != NULL)) return bilan_final(NOM_BILAN);
    while (fgets(ligne, sizeof ligne, entree) != NULL) {
        const char *arguments[8];
        size_t nombre = 0;
        char *mot;
        int trop = 0;
        if (!VERIF(strchr(ligne, '\n') != NULL || feof(entree))) break;   /* ligne trop longue */
        for (mot = strtok(ligne, " \t\r\n"); mot != NULL; mot = strtok(NULL, " \t\r\n")) {
            if (nombre == 8) { trop = 1; break; }
            arguments[nombre++] = mot;
        }
        if (!VERIF(!trop)) break;
        if (nombre == 0) continue;
        if (strcmp(arguments[0], "quit") == 0) break;
        int code = contacts_executer(&annuaire, (int)nombre, arguments, entree, stdout);
        if (!VERIF(code == 0)) {
            fprintf(stderr, "  %s : %s\n", arguments[0], contacts_message_erreur(code));
            break;
        }
    }
    VERIF(!ferror(entree));
    VERIF(fclose(entree) == 0);
    printf("\nScenario contacts : %zu contact(s) restant(s).\n", contacts_nombre(&annuaire));
    contacts_liberer(&annuaire);
    return bilan_final(NOM_BILAN);
}
