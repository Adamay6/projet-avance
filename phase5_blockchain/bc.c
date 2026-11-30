/// \file bc.c
/// \author Nada ARABA
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "bc.h"
#include "../phase5_adam/merkle.h"
#include "../phase3_interprete/table_clefs.h"   /* table_identifiant_valide */

static const char hash_nul[DIGEST_HEX_TAILLE] =
    "0000000000000000000000000000000000000000000000000000000000000000";

/* SHA-256 en hexadecimal d'un texte. */
static void hash_texte(const char *texte, size_t taille, char hex[DIGEST_HEX_TAILLE]) {
    uint8_t digest[DIGEST_TAILLE];
    digest_octets((const uint8_t *)texte, taille, digest);
    digest_vers_hex(digest, hex);
}

/* 64 caracteres hexadecimaux minuscules vers 32 octets. Retourne 0 si le texte est invalide. */
static int hex_vers_octets(const char *hex, uint8_t octets[DIGEST_TAILLE]) {
    for (size_t i = 0; i < DIGEST_TAILLE; i++) {
        int valeur = 0;
        for (size_t j = 0; j < 2; j++) {
            char c = hex[2 * i + j];
            int chiffre = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (chiffre < 0) return 0;
            valeur = 16 * valeur + chiffre;
        }
        octets[i] = (uint8_t)valeur;
    }
    return hex[2 * DIGEST_TAILLE] == '\0';
}

void bc_ligne_requete(const certif_demande_t *d, char ligne[CERTIF_LIGNE_MAX]) {
    snprintf(ligne, CERTIF_LIGNE_MAX, "%s %" PRId64 " %s %s %" PRIx64 " %" PRIx64 " %s",
             certif_code(d->action, d->type), d->date, d->id, d->type == CLEF_SIGN ? "sign" : "crypt",
             d->publique.E, d->publique.N, d->digest);
}

void bc_transaction_hash(const bc_transaction_t *tx, char txid[DIGEST_HEX_TAILLE]) {
    char requete[CERTIF_LIGNE_MAX], texte[CERTIF_LIGNE_MAX + BC_NOM_TAILLE + BC_EMAIL_TAILLE + 32];
    bc_ligne_requete(&tx->demande, requete);
    int n = snprintf(texte, sizeof texte, "%s %s %" PRId64 " %s", tx->emetteur, tx->email, tx->montant, requete);
    hash_texte(texte, n > 0 ? (size_t)n : 0, txid);
}

int bc_email_valide(const char *email) {
    size_t taille, arobases = 0;
    if (email == NULL) return 0;
    taille = strlen(email);
    if (taille < 3 || taille >= BC_EMAIL_TAILLE || email[0] == '@' || email[taille - 1] == '@') return 0;
    for (size_t i = 0; i < taille; i++) {
        unsigned char c = (unsigned char)email[i];
        if (c <= 32 || c >= 127) return 0;   /* pas d'espace ni de caractere de controle */
        if (c == '@') arobases++;
    }
    return arobases == 1;
}

int bc_transaction_creer(bc_transaction_t *tx, const char *emetteur, const char *email, int64_t montant,
                         const certif_demande_t *demande) {
    if (tx == NULL || emetteur == NULL || demande == NULL || montant < 0 ||
        !table_identifiant_valide(emetteur) || !bc_email_valide(email)) return BC_ERREUR_PARAMETRE;
    memset(tx, 0, sizeof *tx);
    strcpy(tx->emetteur, emetteur);
    strcpy(tx->email, email);
    tx->montant = montant;
    tx->demande = *demande;
    bc_transaction_hash(tx, tx->txid);
    return BC_SUCCES;
}

void bc_bloc_racine(const bc_bloc_t *bloc, char racine[DIGEST_HEX_TAILLE]) {
    uint8_t feuilles[BC_MAX_TX * DIGEST_TAILLE], resultat[DIGEST_TAILLE];
    size_t n = bloc->nb_tx <= BC_MAX_TX ? bloc->nb_tx : 0;
    if (n == 0) {   /* Genesis : pas de transaction, la racine marque le bloc d'origine */
        hash_texte(BC_GENESIS, strlen(BC_GENESIS), racine);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (!hex_vers_octets(bloc->tx[i].txid, feuilles + i * DIGEST_TAILLE)) {
            strcpy(racine, hash_nul);   /* identifiant illisible : la verification echouera */
            return;
        }
    }
    if (merkle_racine(feuilles, n, resultat) != MERKLE_SUCCES) strcpy(racine, hash_nul);
    else digest_vers_hex(resultat, racine);
}

void bc_bloc_hash(const bc_bloc_t *bloc, char hash[DIGEST_HEX_TAILLE]) {
    char texte[2 * DIGEST_HEX_TAILLE + BC_NOM_TAILLE + 96];
    int n = snprintf(texte, sizeof texte, "%" PRIu32 " %" PRId64 " %s %s %zu %s %" PRIu64,
                     bloc->index, bloc->horodatage, bloc->hash_precedent, bloc->racine_merkle,
                     bloc->nb_tx, bloc->mineur, bloc->nonce);
    hash_texte(texte, n > 0 ? (size_t)n : 0, hash);
}

int bc_hash_valide(const char *hash, unsigned difficulte) {
    for (unsigned i = 0; i < difficulte; i++)
        if (hash[i] != '0') return 0;
    return 1;
}

static int agrandir(blockchain_t *bc) {
    if (bc->nb < bc->capacite) return BC_SUCCES;
    size_t capacite = bc->capacite == 0 ? 8 : 2 * bc->capacite;
    if (capacite > SIZE_MAX / sizeof *bc->blocs) return BC_ERREUR_MEMOIRE;
    bc_bloc_t *blocs = realloc(bc->blocs, capacite * sizeof *blocs);
    if (blocs == NULL) return BC_ERREUR_MEMOIRE;
    bc->blocs = blocs;
    bc->capacite = capacite;
    return BC_SUCCES;
}

int bc_initialiser(blockchain_t *bc, unsigned difficulte, int64_t date) {
    if (bc == NULL || difficulte > BC_DIFFICULTE_MAX) return BC_ERREUR_PARAMETRE;
    *bc = (blockchain_t){ difficulte, NULL, 0, 0 };
    if (agrandir(bc) != BC_SUCCES) return BC_ERREUR_MEMOIRE;
    bc_bloc_t *genesis = &bc->blocs[0];
    memset(genesis, 0, sizeof *genesis);
    genesis->horodatage = date;
    strcpy(genesis->hash_precedent, hash_nul);   /* pas de predecesseur */
    strcpy(genesis->mineur, BC_GENESIS);          /* non mine : nonce a zero */
    bc_bloc_racine(genesis, genesis->racine_merkle);
    bc_bloc_hash(genesis, genesis->hash);
    bc->nb = 1;
    return BC_SUCCES;
}

void bc_liberer(blockchain_t *bc) {
    if (bc == NULL) return;
    free(bc->blocs);
    *bc = (blockchain_t){ 0, NULL, 0, 0 };
}

const bc_bloc_t *bc_dernier(const blockchain_t *bc) {
    return bc == NULL || bc->nb == 0 ? NULL : &bc->blocs[bc->nb - 1];
}

int bc_ajouter_bloc(blockchain_t *bc, const bc_transaction_t *tx, size_t n, const char *mineur, int64_t date) {
    if (bc == NULL || bc->nb == 0 || tx == NULL || n == 0 || n > BC_MAX_TX || mineur == NULL ||
        !table_identifiant_valide(mineur) || bc->nb > UINT32_MAX) return BC_ERREUR_PARAMETRE;
    if (agrandir(bc) != BC_SUCCES) return BC_ERREUR_MEMOIRE;
    bc_bloc_t *bloc = &bc->blocs[bc->nb];
    memset(bloc, 0, sizeof *bloc);
    bloc->index = (uint32_t)bc->nb;
    bloc->horodatage = date;
    strcpy(bloc->hash_precedent, bc->blocs[bc->nb - 1].hash);
    strcpy(bloc->mineur, mineur);
    bloc->nb_tx = n;
    memcpy(bloc->tx, tx, n * sizeof *tx);
    bc_bloc_racine(bloc, bloc->racine_merkle);
    /* minage : on incremente la nonce jusqu'a obtenir le nombre de zeros demande */
    for (bloc->nonce = 0;; bloc->nonce++) {
        bc_bloc_hash(bloc, bloc->hash);
        if (bc_hash_valide(bloc->hash, bc->difficulte)) break;
    }
    bc->nb++;
    return BC_SUCCES;
}

int bc_verifier(const blockchain_t *bc, size_t *bloc_fautif, const char **raison) {
    const char *probleme = NULL;
    size_t i = 0;
    char calcul[DIGEST_HEX_TAILLE], requete[CERTIF_LIGNE_MAX];
    if (bc == NULL || bc->difficulte > BC_DIFFICULTE_MAX) return BC_ERREUR_PARAMETRE;
    if (bc->nb == 0 || bc->blocs == NULL) probleme = "Genesis absent";
    for (i = 0; probleme == NULL && i < bc->nb; i++) {
        const bc_bloc_t *b = &bc->blocs[i];
        if (b->index != i) { probleme = "numero de bloc incorrect"; break; }
        if (i == 0) {
            if (strcmp(b->hash_precedent, hash_nul) != 0 || b->nonce != 0 || b->nb_tx != 0 ||
                strcmp(b->mineur, BC_GENESIS) != 0) { probleme = "Genesis modifie"; break; }
        } else {
            if (strcmp(b->hash_precedent, bc->blocs[i - 1].hash) != 0) { probleme = "chainage des hash rompu"; break; }
            if (b->nb_tx == 0 || b->nb_tx > BC_MAX_TX) { probleme = "nombre de transactions incorrect"; break; }
        }
        for (size_t t = 0; t < b->nb_tx && probleme == NULL; t++) {
            bc_transaction_hash(&b->tx[t], calcul);
            if (strcmp(calcul, b->tx[t].txid) != 0) probleme = "transaction modifiee";
            bc_ligne_requete(&b->tx[t].demande, requete);
            if (probleme == NULL && !certif_verifier_ligne(requete)) probleme = "requete modifiee";
        }
        if (probleme != NULL) break;
        bc_bloc_racine(b, calcul);
        if (strcmp(calcul, b->racine_merkle) != 0) { probleme = "racine de Merkle incorrecte"; break; }
        bc_bloc_hash(b, calcul);
        if (strcmp(calcul, b->hash) != 0) { probleme = "hash du bloc incorrect"; break; }
        if (i > 0 && !bc_hash_valide(b->hash, bc->difficulte)) { probleme = "bloc non mine (difficulte)"; break; }
    }
    if (probleme == NULL) return BC_SUCCES;
    if (bloc_fautif != NULL) *bloc_fautif = i;
    if (raison != NULL) *raison = probleme;
    return BC_ERREUR_INTEGRITE;
}

static int meme_clef(const rsaKey_t *a, const rsaKey_t *b) {
    return a->E == b->E && a->N == b->N;
}

/* Applique une transaction a l'etat de la clef (si elle la concerne). */
static void appliquer(const bc_transaction_t *tx, uint32_t bloc, const rsaKey_t *clef, bc_etat_clef_t *etat) {
    const certif_demande_t *d = &tx->demande;
    if (!meme_clef(&d->publique, clef)) return;
    if (d->action == CERTIF_DECLARATION && !etat->declaree) {
        etat->declaree = true;
        etat->type = d->type;
        strcpy(etat->proprietaire, tx->emetteur);
        strcpy(etat->keyid, d->id);
        etat->date_creation = d->date;
        etat->bloc_creation = bloc;
    } else if (d->action == CERTIF_REVOCATION && etat->declaree && !etat->revoquee) {
        etat->revoquee = true;
        etat->date_revocation = d->date;
        etat->bloc_revocation = bloc;
    }
}

static void etat_complet(const blockchain_t *bc, const bc_transaction_t *avant, size_t n,
                         const rsaKey_t *clef, bc_etat_clef_t *etat) {
    memset(etat, 0, sizeof *etat);
    for (size_t i = 0; i < bc->nb; i++)
        for (size_t t = 0; t < bc->blocs[i].nb_tx; t++)
            appliquer(&bc->blocs[i].tx[t], bc->blocs[i].index, clef, etat);
    for (size_t t = 0; t < n; t++) appliquer(&avant[t], (uint32_t)bc->nb, clef, etat);
}

int bc_etat_clef(const blockchain_t *bc, const rsaKey_t *clef, bc_etat_clef_t *etat) {
    bc_etat_clef_t e;
    if (bc == NULL || clef == NULL) return 0;
    etat_complet(bc, NULL, 0, clef, &e);
    if (etat != NULL) *etat = e;
    return e.declaree;
}

int bc_transaction_acceptable(const blockchain_t *bc, const bc_transaction_t *avant, size_t n,
                              const bc_transaction_t *tx) {
    char calcul[DIGEST_HEX_TAILLE], requete[CERTIF_LIGNE_MAX];
    bc_etat_clef_t etat;
    if (bc == NULL || tx == NULL || (avant == NULL && n > 0)) return 0;
    bc_transaction_hash(tx, calcul);
    bc_ligne_requete(&tx->demande, requete);
    if (strcmp(calcul, tx->txid) != 0 || !certif_verifier_ligne(requete) || tx->montant < 0) return 0;
    /* rejeu : la meme requete (meme digest) ne peut etre archivee qu'une fois */
    for (size_t i = 0; i < bc->nb; i++)
        for (size_t t = 0; t < bc->blocs[i].nb_tx; t++)
            if (strcmp(bc->blocs[i].tx[t].demande.digest, tx->demande.digest) == 0) return 0;
    for (size_t t = 0; t < n; t++)
        if (strcmp(avant[t].demande.digest, tx->demande.digest) == 0) return 0;
    etat_complet(bc, avant, n, &tx->demande.publique, &etat);
    if (tx->demande.action == CERTIF_DECLARATION) return !etat.declaree;   /* clef jamais declaree */
    return etat.declaree && !etat.revoquee && etat.type == tx->demande.type &&
           strcmp(etat.proprietaire, tx->emetteur) == 0;
}

static void ecrire_date(int64_t date, FILE *sortie) {
    char texte[32];
    time_t t = (time_t)date;
    struct tm *tm = localtime(&t);
    if (tm != NULL && strftime(texte, sizeof texte, "%d/%m/%Y %H:%M:%S", tm) > 0) fputs(texte, sortie);
    else fprintf(sortie, "%" PRId64, date);
}

void bc_afficher_bloc(const bc_bloc_t *b, FILE *sortie) {
    fprintf(sortie, "Bloc %" PRIu32 "%s, cree le ", b->index, b->index == 0 ? " (Genesis)" : "");
    ecrire_date(b->horodatage, sortie);
    fprintf(sortie, "\n  hash precedent : %s\n  racine Merkle  : %s\n  nonce          : %" PRIu64
                    "\n  mineur         : %s\n  hash           : %s\n  transactions   : %zu\n",
            b->hash_precedent, b->racine_merkle, b->nonce, b->mineur, b->hash, b->nb_tx);
    for (size_t t = 0; t < b->nb_tx; t++) {
        const bc_transaction_t *tx = &b->tx[t];
        const certif_demande_t *d = &tx->demande;
        fprintf(sortie, "    %s %s %s (%s) E=%" PRIx64 " N=%" PRIx64 " : %s <%s> -> Institution, %" PRId64
                        " tokens, requete du ",
                certif_code(d->action, d->type), tx->emetteur, d->id, d->type == CLEF_SIGN ? "sign" : "crypt",
                d->publique.E, d->publique.N, tx->emetteur, tx->email, tx->montant);
        ecrire_date(d->date, sortie);
        fprintf(sortie, "\n      txid %s\n", tx->txid);
    }
}

void bc_afficher(const blockchain_t *bc, FILE *sortie) {
    fprintf(sortie, "Blockchain : %zu bloc(s), difficulte %u\n", bc->nb, bc->difficulte);
    for (size_t i = 0; i < bc->nb; i++) bc_afficher_bloc(&bc->blocs[i], sortie);
}

size_t bc_afficher_clefs(const blockchain_t *bc, const char *emetteur, FILE *sortie) {
    size_t nombre = 0;
    for (size_t i = 0; i < bc->nb; i++) {
        for (size_t t = 0; t < bc->blocs[i].nb_tx; t++) {
            const bc_transaction_t *tx = &bc->blocs[i].tx[t];
            if (tx->demande.action != CERTIF_DECLARATION || strcmp(tx->emetteur, emetteur) != 0) continue;
            bc_etat_clef_t etat;
            bc_etat_clef(bc, &tx->demande.publique, &etat);
            /* une clef n'est comptee qu'a sa premiere declaration */
            if (etat.bloc_creation != bc->blocs[i].index || strcmp(etat.keyid, tx->demande.id) != 0) continue;
            fprintf(sortie, "%s (%s) E=%" PRIx64 " N=%" PRIx64 " : declaree le ", etat.keyid,
                    etat.type == CLEF_SIGN ? "sign" : "crypt", tx->demande.publique.E, tx->demande.publique.N);
            ecrire_date(etat.date_creation, sortie);
            if (etat.revoquee) {
                fputs(", revoquee le ", sortie);
                ecrire_date(etat.date_revocation, sortie);
            }
            fputc('\n', sortie);
            nombre++;
        }
    }
    return nombre;
}

void bc_afficher_identite(const blockchain_t *bc, const bc_compte_t *compte, FILE *sortie) {
    fprintf(sortie, "Identite de %s : %s\nClefs publiques archivees :\n", compte->nom, compte->email);
    if (bc_afficher_clefs(bc, compte->nom, sortie) == 0) fputs("  (aucune)\n", sortie);
}

const char *bc_message(int code) {
    switch (code) {
    case BC_SUCCES: return "Succes.";
    case BC_ERREUR_PARAMETRE: return "Parametre invalide.";
    case BC_ERREUR_MEMOIRE: return "Memoire insuffisante.";
    case BC_ERREUR_INTEGRITE: return "Blockchain alteree.";
    case BC_ERREUR_FICHIER: return "Fichier absent, illisible ou impossible a ecrire.";
    case BC_ERREUR_FORMAT: return "Fichier du registre ou journal des requetes invalide.";
    case BC_ERREUR_SOLDE: return "Solde insuffisant.";
    case BC_ERREUR_REFUSEE: return "Transaction refusee (deja archivee, clef deja declaree ou revocation impossible).";
    case BC_ERREUR_FILE_VIDE: return "Aucune transaction en attente.";
    case BC_ERREUR_COMPTE: return "Utilisateur inconnu.";
    default: return "Erreur inconnue.";
    }
}
