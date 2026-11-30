/// \file bc.h
/// \author Nada ARABA
/// \brief Phase 5 : blockchain du registre d'authentification des clefs publiques.
///        Ce header (bc.h, comme dans le sujet) decrit la structure de la blockchain, des blocs,
///        des transactions et des comptes (Account du header bc_rsa.h fourni).
///
/// Une transaction archive une requete certify / revoke (NCK, NSK, RCK, RSK) payee par un client.
/// Un bloc contient au plus BC_MAX_TX transactions, la racine de Merkle de leurs identifiants
/// (merkle_racine, phase5_adam) et le hash du bloc precedent. Il est mine : son hash, en hexadecimal,
/// commence par `difficulte` zeros. Le Genesis n'est pas mine et ne contient aucune transaction.
///
/// Textes haches (SHA-256, resultat en hexadecimal minuscule) :
///   transaction : "<emetteur> <email> <montant> <ligne de la requete>"   (ligne au format de certification.h)
///   bloc        : "<index> <horodatage> <hash precedent> <racine> <nb_tx> <mineur> <nonce>"
///   racine      : merkle_racine des identifiants de transactions ; pour le Genesis, SHA-256 de "Genesis".
#ifndef BC_H
#define BC_H

#include <stdbool.h>
#include <stdio.h>
#include "../phase4_digest/certification.h"   /* certif_demande_t, digest */

#define BC_DIFFICULTE 4         /* zeros initiaux du hash d'un bloc mine (cahier des charges) */
#define BC_DIFFICULTE_MAX 16
#define BC_MAX_TX 5             /* transactions par bloc */
#define BC_GENESIS "Genesis"
#define BC_NOM_TAILLE (NAME_MAX_SIZE + 1)
#define BC_EMAIL_TAILLE 64      /* adresse mail de l'emetteur, '\0' compris */

/* Codes de retour de la phase 5, a partir de -40 (pas de collision avec RSA_*, CMD_*, CONTACTS_*). */
typedef enum {
    BC_SUCCES = 0,
    BC_ERREUR_PARAMETRE = -40,
    BC_ERREUR_MEMOIRE = -41,
    BC_ERREUR_INTEGRITE = -42,   /* chaine alteree */
    BC_ERREUR_FICHIER = -43,
    BC_ERREUR_FORMAT = -44,      /* fichier du registre ou journal des requetes invalide */
    BC_ERREUR_SOLDE = -45,       /* solde insuffisant */
    BC_ERREUR_REFUSEE = -46,     /* transaction rejouee, clef deja declaree, revocation impossible */
    BC_ERREUR_FILE_VIDE = -47,   /* rien a miner */
    BC_ERREUR_COMPTE = -48       /* utilisateur inconnu */
} bc_resultat_t;

/* Compte d'un client ou de l'Institution, avec son identite (sujet : « identite de l'emetteur »). */
typedef struct {
    char nom[BC_NOM_TAILLE];
    char email[BC_EMAIL_TAILLE];
    int64_t solde;                  /* tokens */
} bc_compte_t;

typedef struct {
    char emetteur[BC_NOM_TAILLE];   /* client qui paie la transaction (user1 ... userN) */
    char email[BC_EMAIL_TAILLE];    /* son adresse mail, archivee avec la transaction */
    int64_t montant;                /* tokens verses a l'Institution */
    certif_demande_t demande;       /* requete certify / revoke */
    char txid[DIGEST_HEX_TAILLE];   /* SHA-256 de la transaction */
} bc_transaction_t;

typedef struct {
    uint32_t index;
    int64_t horodatage;                     /* secondes depuis 1970 */
    char hash_precedent[DIGEST_HEX_TAILLE];
    char racine_merkle[DIGEST_HEX_TAILLE];
    uint64_t nonce;
    char mineur[BC_NOM_TAILLE];
    size_t nb_tx;
    bc_transaction_t tx[BC_MAX_TX];
    char hash[DIGEST_HEX_TAILLE];
} bc_bloc_t;

typedef struct {
    unsigned difficulte;
    bc_bloc_t *blocs;   /* blocs[0] est le Genesis */
    size_t nb;
    size_t capacite;
} blockchain_t;

/* Etat d'une clef publique d'apres les transactions de la chaine. */
typedef struct {
    bool declaree;
    bool revoquee;
    type_clef_t type;
    char proprietaire[BC_NOM_TAILLE];
    char keyid[NAME_MAX_SIZE + 1];
    int64_t date_creation;     /* date de la requete de declaration */
    int64_t date_revocation;
    uint32_t bloc_creation;
    uint32_t bloc_revocation;
} bc_etat_clef_t;

/* Ligne de la requete, au format de certification.h (avec son digest, sans '\n'). */
void bc_ligne_requete(const certif_demande_t *demande, char ligne[CERTIF_LIGNE_MAX]);

/* Adresse mail acceptee : 3 a 63 caracteres imprimables sans espace, un seul '@' entoure de texte. */
int bc_email_valide(const char *email);

/* Remplit la transaction et calcule son identifiant. BC_SUCCES ou BC_ERREUR_PARAMETRE. */
int bc_transaction_creer(bc_transaction_t *tx, const char *emetteur, const char *email, int64_t montant,
                         const certif_demande_t *demande);
/* Recalcule l'identifiant d'une transaction. */
void bc_transaction_hash(const bc_transaction_t *tx, char txid[DIGEST_HEX_TAILLE]);

void bc_bloc_racine(const bc_bloc_t *bloc, char racine[DIGEST_HEX_TAILLE]);
void bc_bloc_hash(const bc_bloc_t *bloc, char hash[DIGEST_HEX_TAILLE]);
/* 1 si le hash commence par `difficulte` zeros. */
int bc_hash_valide(const char *hash, unsigned difficulte);

/* Chaine reduite au Genesis (non mine, sans transaction). */
int bc_initialiser(blockchain_t *bc, unsigned difficulte, int64_t date);
void bc_liberer(blockchain_t *bc);
const bc_bloc_t *bc_dernier(const blockchain_t *bc);

/*
 * Cree, mine et ajoute un bloc avec les n transactions donnees (1 <= n <= BC_MAX_TX).
 * Les transactions doivent etre acceptables (bc_transaction_acceptable) : c'est au registre de verifier.
 */
int bc_ajouter_bloc(blockchain_t *bc, const bc_transaction_t *tx, size_t n, const char *mineur, int64_t date);

/*
 * Test d'integrite : Genesis present et intact, index, chainage des hash, hash de chaque bloc,
 * difficulte, identifiant de chaque transaction, digest de chaque requete, racines de Merkle.
 * En cas d'erreur, bloc et raison (si non NULL) indiquent le premier probleme.
 */
int bc_verifier(const blockchain_t *bc, size_t *bloc, const char **raison);

/* Recherche la clef (E, N) dans la chaine. Retourne 1 si elle a ete declaree, 0 sinon. */
int bc_etat_clef(const blockchain_t *bc, const rsaKey_t *clef, bc_etat_clef_t *etat);

/*
 * Une transaction est acceptable si sa requete est intacte et pas deja dans la chaine (rejeu),
 * si une declaration porte sur une clef qui n'est pas active, et si une revocation porte sur une clef
 * active declaree par le meme emetteur. `avant` contient les n transactions deja retenues pour le bloc.
 */
int bc_transaction_acceptable(const blockchain_t *bc, const bc_transaction_t *avant, size_t n,
                              const bc_transaction_t *tx);

/* Affichages. */
void bc_afficher_bloc(const bc_bloc_t *bloc, FILE *sortie);
void bc_afficher(const blockchain_t *bc, FILE *sortie);
/* Clefs declarees par un emetteur, avec leur etat. Retourne le nombre de clefs affichees. */
size_t bc_afficher_clefs(const blockchain_t *bc, const char *emetteur, FILE *sortie);
/* Identite d'un emetteur : nom, adresse mail et clefs publiques archivees. */
void bc_afficher_identite(const blockchain_t *bc, const bc_compte_t *compte, FILE *sortie);

const char *bc_message(int code);

#endif
