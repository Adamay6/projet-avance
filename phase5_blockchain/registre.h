/// \file registre.h
/// \author Nada ARABA
/// \brief Phase 5 : registre d'authentification des clefs publiques (autorite de certification simulee).
///
/// Boucle principale du sujet :
///  1. un utilisateur cree une transaction vers l'Institution (declaration ou revocation d'une clef,
///     requete ecrite par certify / revoke) ; elle lui coute REG_COUT tokens, debites si son solde suffit ;
///  2. la transaction est mise en file ;
///  3. un mineur tire au hasard parmi les utilisateurs prend au plus BC_MAX_TX transactions dans la file,
///     les verifie, mine le bloc, l'ajoute a la blockchain et recoit REG_RECOMPENSE tokens de l'Institution.
/// Une transaction refusee au minage (clef deja declaree, revocation impossible) est remboursee.
#ifndef REGISTRE_H
#define REGISTRE_H

#include "bc.h"

#define REG_INSTITUTION "Institution"
#define REG_NB_UTILISATEURS 5           /* user1 ... user5 */
#define REG_SOLDE_UTILISATEUR 100
#define REG_SOLDE_INSTITUTION 1000
#define REG_COUT 10                     /* N : prix d'une transaction */
#define REG_RECOMPENSE 5                /* n < N : retribution du mineur */
#define REG_FICHIER "diypg_registre.txt"

#define REG_DOMAINE "diypg.fr"        /* adresses par defaut : user1@diypg.fr, institution@diypg.fr */

typedef bc_compte_t reg_compte_t;    /* compte : nom, adresse mail, solde (bc.h) */

typedef struct {
    blockchain_t chaine;
    reg_compte_t comptes[1 + REG_NB_UTILISATEURS];   /* comptes[0] : Institution */
    bc_transaction_t *file;                          /* transactions payees, en attente de minage */
    size_t nb_file;
    size_t capacite_file;
    int64_t cout;
    int64_t recompense;
    uint64_t alea;                                   /* etat du generateur qui tire le mineur */
    int64_t date_fixe;                               /* 0 : heure courante ; sinon date imposee (tests) */
} registre_t;

/* Registre neuf : Genesis, comptes initiaux, file vide. graine 0 : graine tiree de l'heure. */
int registre_initialiser(registre_t *reg, unsigned difficulte, uint64_t graine);
void registre_liberer(registre_t *reg);

/* Compte d'un utilisateur ou de l'Institution, NULL si inconnu. */
reg_compte_t *registre_compte(registre_t *reg, const char *nom);

/* Change l'adresse mail d'un compte (identite de l'emetteur). Les transactions deja archivees gardent
 * l'adresse de leur creation. BC_SUCCES, BC_ERREUR_COMPTE ou BC_ERREUR_PARAMETRE (adresse invalide). */
int registre_modifier_email(registre_t *reg, const char *nom, const char *email);

/*
 * Nouvelle transaction de l'utilisateur vers l'Institution. Verifie que l'utilisateur existe
 * (pas l'Institution), que la requete n'est pas deja en file ou dans la chaine (rejeu) et que son solde
 * couvre le cout, puis debite l'utilisateur, credite l'Institution et met la transaction en file.
 * BC_SUCCES, BC_ERREUR_COMPTE, BC_ERREUR_REFUSEE, BC_ERREUR_SOLDE, BC_ERREUR_MEMOIRE ou BC_ERREUR_PARAMETRE.
 */
int registre_soumettre(registre_t *reg, const char *utilisateur, const certif_demande_t *demande);

/*
 * Soumet, pour l'utilisateur, chaque requete du journal ecrit par certify / revoke (lu avec la file
 * de requetes de phase5_adam). Les requetes deja soumises sont ignorees : on peut relire le meme journal.
 * La lecture s'arrete au premier solde insuffisant. ajoutees et ignorees peuvent etre NULL.
 */
int registre_importer(registre_t *reg, const char *utilisateur, const char *journal,
                      size_t *ajoutees, size_t *ignorees);

/*
 * Tire un mineur au hasard parmi les utilisateurs, verifie les premieres transactions de la file
 * (au plus BC_MAX_TX), rembourse celles qui sont refusees, mine le bloc et paie le mineur.
 * mineur (si non NULL) recoit son nom ; nb_tx et refusees (si non NULL) les nombres de transactions.
 * BC_ERREUR_FILE_VIDE si rien n'est en attente ; BC_ERREUR_INTEGRITE si la chaine est alteree ;
 * BC_ERREUR_REFUSEE si toutes les transactions examinees ont ete refusees (aucun bloc cree).
 */
int registre_miner(registre_t *reg, char mineur[BC_NOM_TAILLE], size_t *nb_tx, size_t *refusees);

/*
 * Fichier texte du registre, version 2 (parametres, comptes avec adresse mail, blocs, transactions, file). registre_charger remplace
 * le registre seulement si le fichier est lisible et bien forme ; l'integrite de la chaine est a verifier
 * ensuite avec bc_verifier, pour pouvoir signaler le bloc altere.
 */
int registre_sauver(const registre_t *reg, const char *fichier);
int registre_charger(registre_t *reg, const char *fichier);

void registre_afficher_comptes(const registre_t *reg, FILE *sortie);

#endif
