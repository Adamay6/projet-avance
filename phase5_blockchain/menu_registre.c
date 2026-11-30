/// \file menu_registre.c
/// \author Nada ARABA
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include "menu_registre.h"

/* Lit une ligne de reponse (sans '\n'). 0 a la fin de l'entree. Une ligne trop longue est videe. */
static int lire_reponse(FILE *entree, char *texte, size_t taille) {
    if (fgets(texte, (int)taille, entree) == NULL) return 0;
    size_t n = strlen(texte);
    if (n > 0 && texte[n - 1] == '\n') texte[--n] = '\0';
    else if (!feof(entree)) {
        int c;
        while ((c = fgetc(entree)) != EOF && c != '\n') {}
    }
    if (n > 0 && texte[n - 1] == '\r') texte[--n] = '\0';
    return 1;
}

static int demander(FILE *entree, FILE *sortie, const char *question, char *texte, size_t taille) {
    fputs(question, sortie);
    fflush(sortie);
    return lire_reponse(entree, texte, taille);
}

static int lire_hex64(const char *texte, uint64_t *valeur) {
    char *fin;
    if (texte[0] == '\0' || texte[0] == '-' || texte[0] == '+') return 0;
    errno = 0;
    uintmax_t v = strtoumax(texte, &fin, 16);
    if (errno == ERANGE || *fin != '\0' || v > UINT64_MAX) return 0;
    *valeur = (uint64_t)v;
    return 1;
}

static int demander_clef(FILE *entree, FILE *sortie, rsaKey_t *clef) {
    char texte[64];
    if (!demander(entree, sortie, "Exposant public E (hex) : ", texte, sizeof texte) || !lire_hex64(texte, &clef->E))
        return 0;
    return demander(entree, sortie, "Module N (hex) : ", texte, sizeof texte) && lire_hex64(texte, &clef->N);
}

static void afficher_menu(FILE *sortie) {
    fputs("\n=== Registre des clefs publiques (blockchain) ===\n"
          "1. Comptes\n"
          "2. Nouvelle transaction : requetes certify / revoke d'un utilisateur\n"
          "3. Miner un bloc\n"
          "4. Afficher la blockchain\n"
          "5. Afficher un bloc\n"
          "6. Verifier l'integrite\n"
          "7. Proprietaire d'une clef\n"
          "8. Clefs d'un utilisateur\n"
          "9. Etat d'une clef (revoquee ?, date de creation)\n"
          "10. Identite d'un utilisateur (email et clefs publiques)\n"
          "11. Modifier l'email d'un utilisateur\n"
          "0. Enregistrer et quitter\n", sortie);
}

static void nouvelle_transaction(registre_t *reg, const char *journal, FILE *entree, FILE *sortie) {
    char utilisateur[64], chemin[FILENAME_MAX], question[FILENAME_MAX + 48];
    size_t ajoutees, ignorees;
    if (!demander(entree, sortie, "Utilisateur (user1 a user5) : ", utilisateur, sizeof utilisateur)) return;
    snprintf(question, sizeof question, "Journal des requetes [%s] : ", journal);
    if (!demander(entree, sortie, question, chemin, sizeof chemin)) return;
    int res = registre_importer(reg, utilisateur, chemin[0] != '\0' ? chemin : journal, &ajoutees, &ignorees);
    fprintf(sortie, "%zu transaction(s) mise(s) en file, %zu deja soumise(s).\n", ajoutees, ignorees);
    if (res != BC_SUCCES) fprintf(sortie, "Erreur : %s\n", bc_message(res));
}

static void miner(registre_t *reg, FILE *sortie) {
    char mineur[BC_NOM_TAILLE] = "";
    size_t nb_tx, refusees;
    int res = registre_miner(reg, mineur, &nb_tx, &refusees);
    if (refusees > 0) fprintf(sortie, "%zu transaction(s) refusee(s) et remboursee(s).\n", refusees);
    if (res == BC_SUCCES) {
        const bc_bloc_t *b = bc_dernier(&reg->chaine);
        fprintf(sortie, "Bloc %" PRIu32 " mine par %s (%zu transaction(s), nonce %" PRIu64 ", %" PRId64
                        " tokens de recompense).\nHash : %s\n",
                b->index, mineur, nb_tx, b->nonce, reg->recompense, b->hash);
    } else {
        fprintf(sortie, "Erreur : %s\n", bc_message(res));
    }
}

static void afficher_un_bloc(const registre_t *reg, FILE *entree, FILE *sortie) {
    char texte[32], *fin;
    if (!demander(entree, sortie, "Numero du bloc : ", texte, sizeof texte)) return;
    errno = 0;
    unsigned long long numero = strtoull(texte, &fin, 10);
    if (texte[0] == '\0' || texte[0] == '-' || *fin != '\0' || errno == ERANGE || numero >= reg->chaine.nb)
        fprintf(sortie, "Erreur : bloc inexistant (0 a %zu).\n", reg->chaine.nb - 1);
    else bc_afficher_bloc(&reg->chaine.blocs[numero], sortie);
}

static void verifier(const registre_t *reg, FILE *sortie) {
    size_t bloc = 0;
    const char *raison = NULL;
    if (bc_verifier(&reg->chaine, &bloc, &raison) == BC_SUCCES)
        fprintf(sortie, "Integrite verifiee : Genesis, chainage, hash, difficulte et racines de Merkle de %zu bloc(s).\n",
                reg->chaine.nb);
    else fprintf(sortie, "Blockchain alteree : bloc %zu, %s.\n", bloc, raison);
}

static void etat_clef(const registre_t *reg, FILE *entree, FILE *sortie, int detail) {
    rsaKey_t clef;
    bc_etat_clef_t etat;
    if (!demander_clef(entree, sortie, &clef)) {
        fputs("Erreur : clef invalide (hexadecimal attendu).\n", sortie);
        return;
    }
    if (!bc_etat_clef(&reg->chaine, &clef, &etat)) {
        fputs("Clef inconnue du registre.\n", sortie);
        return;
    }
    fprintf(sortie, "Proprietaire : %s, clef %s (%s), declaree au bloc %" PRIu32 "\n", etat.proprietaire,
            etat.keyid, etat.type == CLEF_SIGN ? "sign" : "crypt", etat.bloc_creation);
    if (!detail) return;
    char date[32];
    time_t t = (time_t)etat.date_creation;
    struct tm *tm = localtime(&t);
    if (tm != NULL && strftime(date, sizeof date, "%d/%m/%Y %H:%M:%S", tm) > 0)
        fprintf(sortie, "Date de creation : %s\n", date);
    if (etat.revoquee) fprintf(sortie, "Clef REVOQUEE au bloc %" PRIu32 ".\n", etat.bloc_revocation);
    else fputs("Clef valide (non revoquee).\n", sortie);
}

static void identite(registre_t *reg, FILE *entree, FILE *sortie) {
    char nom[64];
    if (!demander(entree, sortie, "Utilisateur : ", nom, sizeof nom)) return;
    const reg_compte_t *compte = registre_compte(reg, nom);
    if (compte == NULL) fprintf(sortie, "Erreur : %s\n", bc_message(BC_ERREUR_COMPTE));
    else bc_afficher_identite(&reg->chaine, compte, sortie);
}

static void modifier_email(registre_t *reg, FILE *entree, FILE *sortie) {
    char nom[64], email[128];
    if (!demander(entree, sortie, "Utilisateur : ", nom, sizeof nom) ||
        !demander(entree, sortie, "Nouvel email : ", email, sizeof email)) return;
    int res = registre_modifier_email(reg, nom, email);
    if (res == BC_SUCCES) fprintf(sortie, "Email de %s : %s\n", nom, email);
    else fprintf(sortie, "Erreur : %s\n", res == BC_ERREUR_PARAMETRE ? "adresse mail invalide." : bc_message(res));
}

int registre_menu(registre_t *reg, const char *fichier, const char *journal, FILE *entree, FILE *sortie) {
    char choix[16], nom[64];
    if (reg == NULL || fichier == NULL || journal == NULL || entree == NULL || sortie == NULL)
        return BC_ERREUR_PARAMETRE;
    for (;;) {
        afficher_menu(sortie);
        if (!demander(entree, sortie, "Choix : ", choix, sizeof choix) || strcmp(choix, "0") == 0) break;
        if (strcmp(choix, "1") == 0) registre_afficher_comptes(reg, sortie);
        else if (strcmp(choix, "2") == 0) nouvelle_transaction(reg, journal, entree, sortie);
        else if (strcmp(choix, "3") == 0) miner(reg, sortie);
        else if (strcmp(choix, "4") == 0) bc_afficher(&reg->chaine, sortie);
        else if (strcmp(choix, "5") == 0) afficher_un_bloc(reg, entree, sortie);
        else if (strcmp(choix, "6") == 0) verifier(reg, sortie);
        else if (strcmp(choix, "7") == 0) etat_clef(reg, entree, sortie, 0);
        else if (strcmp(choix, "8") == 0) {
            if (demander(entree, sortie, "Utilisateur : ", nom, sizeof nom) &&
                bc_afficher_clefs(&reg->chaine, nom, sortie) == 0)
                fputs("Aucune clef declaree par cet utilisateur.\n", sortie);
        }
        else if (strcmp(choix, "9") == 0) etat_clef(reg, entree, sortie, 1);
        else if (strcmp(choix, "10") == 0) identite(reg, entree, sortie);
        else if (strcmp(choix, "11") == 0) modifier_email(reg, entree, sortie);
        else fputs("Choix inconnu.\n", sortie);
    }
    int res = registre_sauver(reg, fichier);
    if (res == BC_SUCCES) fprintf(sortie, "\nRegistre enregistre dans %s\n", fichier);
    else fprintf(sortie, "\nErreur : %s\n", bc_message(res));
    return res;
}

int registre_ouvrir(registre_t *reg, const char *fichier, FILE *sortie) {
    size_t bloc = 0;
    const char *raison = NULL;
    FILE *existe = fopen(fichier, "r");
    if (existe == NULL) {
        fprintf(sortie, "Nouveau registre : Genesis cree, comptes initialises.\n");
        return BC_SUCCES;   /* le registre initialise reste tel quel */
    }
    fclose(existe);
    int res = registre_charger(reg, fichier);
    if (res != BC_SUCCES) return res;
    if (bc_verifier(&reg->chaine, &bloc, &raison) != BC_SUCCES)
        fprintf(sortie, "ATTENTION : blockchain alteree (bloc %zu, %s). Le minage est bloque.\n", bloc, raison);
    else fprintf(sortie, "Registre charge depuis %s : %zu bloc(s), integrite verifiee.\n", fichier, reg->chaine.nb);
    return BC_SUCCES;
}
