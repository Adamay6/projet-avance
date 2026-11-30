/// \file registre.c
/// \author Nada ARABA
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "registre.h"
#include "../phase3_interprete/table_clefs.h"   /* table_identifiant_valide */
#include "../phase5_adam/file_requetes.h"       /* lecture du journal des requetes */

#define REG_LIGNE_MAX 1024

/* Generateur xorshift64* : suffisant pour tirer un mineur (pas un usage cryptographique). */
static uint64_t aleatoire(registre_t *reg) {
    uint64_t x = reg->alea;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    reg->alea = x;
    return x * UINT64_C(2685821657736338717);
}

static int64_t maintenant(const registre_t *reg) {
    return reg->date_fixe != 0 ? reg->date_fixe : (int64_t)time(NULL);
}

static void comptes_initiaux(registre_t *reg) {
    snprintf(reg->comptes[0].nom, BC_NOM_TAILLE, "%s", REG_INSTITUTION);
    snprintf(reg->comptes[0].email, BC_EMAIL_TAILLE, "institution@%s", REG_DOMAINE);
    reg->comptes[0].solde = REG_SOLDE_INSTITUTION;
    for (int i = 1; i <= REG_NB_UTILISATEURS; i++) {
        snprintf(reg->comptes[i].nom, BC_NOM_TAILLE, "user%d", i);
        snprintf(reg->comptes[i].email, BC_EMAIL_TAILLE, "user%d@%s", i, REG_DOMAINE);
        reg->comptes[i].solde = REG_SOLDE_UTILISATEUR;
    }
}

int registre_initialiser(registre_t *reg, unsigned difficulte, uint64_t graine) {
    if (reg == NULL) return BC_ERREUR_PARAMETRE;
    memset(reg, 0, sizeof *reg);
    int res = bc_initialiser(&reg->chaine, difficulte, (int64_t)time(NULL));
    if (res != BC_SUCCES) return res;
    comptes_initiaux(reg);
    reg->cout = REG_COUT;
    reg->recompense = REG_RECOMPENSE;
    if (graine == 0) graine = (uint64_t)time(NULL) ^ ((uint64_t)clock() << 32) ^ (uint64_t)(uintptr_t)reg;
    reg->alea = graine != 0 ? graine : UINT64_C(0x9e3779b97f4a7c15);
    return BC_SUCCES;
}

void registre_liberer(registre_t *reg) {
    if (reg == NULL) return;
    bc_liberer(&reg->chaine);
    free(reg->file);
    reg->file = NULL;
    reg->nb_file = reg->capacite_file = 0;
}

reg_compte_t *registre_compte(registre_t *reg, const char *nom) {
    if (reg == NULL || nom == NULL) return NULL;
    for (int i = 0; i <= REG_NB_UTILISATEURS; i++)
        if (strcmp(reg->comptes[i].nom, nom) == 0) return &reg->comptes[i];
    return NULL;
}

int registre_modifier_email(registre_t *reg, const char *nom, const char *email) {
    reg_compte_t *compte = registre_compte(reg, nom);
    if (compte == NULL) return BC_ERREUR_COMPTE;
    if (!bc_email_valide(email)) return BC_ERREUR_PARAMETRE;
    strcpy(compte->email, email);
    return BC_SUCCES;
}

static int deja_soumise(const registre_t *reg, const char *digest) {
    for (size_t i = 0; i < reg->nb_file; i++)
        if (strcmp(reg->file[i].demande.digest, digest) == 0) return 1;
    for (size_t i = 0; i < reg->chaine.nb; i++)
        for (size_t t = 0; t < reg->chaine.blocs[i].nb_tx; t++)
            if (strcmp(reg->chaine.blocs[i].tx[t].demande.digest, digest) == 0) return 1;
    return 0;
}

static int mettre_en_file(registre_t *reg, const bc_transaction_t *tx) {
    if (reg->nb_file == reg->capacite_file) {
        size_t capacite = reg->capacite_file == 0 ? 8 : 2 * reg->capacite_file;
        if (capacite > SIZE_MAX / sizeof *reg->file) return BC_ERREUR_MEMOIRE;
        bc_transaction_t *file = realloc(reg->file, capacite * sizeof *file);
        if (file == NULL) return BC_ERREUR_MEMOIRE;
        reg->file = file;
        reg->capacite_file = capacite;
    }
    reg->file[reg->nb_file++] = *tx;
    return BC_SUCCES;
}

int registre_soumettre(registre_t *reg, const char *utilisateur, const certif_demande_t *demande) {
    bc_transaction_t tx;
    if (reg == NULL || utilisateur == NULL || demande == NULL) return BC_ERREUR_PARAMETRE;
    reg_compte_t *compte = registre_compte(reg, utilisateur);
    if (compte == NULL || compte == &reg->comptes[0]) return BC_ERREUR_COMPTE;   /* pas l'Institution */
    if (deja_soumise(reg, demande->digest)) return BC_ERREUR_REFUSEE;
    if (compte->solde < reg->cout) return BC_ERREUR_SOLDE;
    int res = bc_transaction_creer(&tx, utilisateur, compte->email, reg->cout, demande);
    if (res == BC_SUCCES) res = mettre_en_file(reg, &tx);
    if (res != BC_SUCCES) return res;
    compte->solde -= reg->cout;
    reg->comptes[0].solde += reg->cout;
    return BC_SUCCES;
}

int registre_importer(registre_t *reg, const char *utilisateur, const char *journal,
                      size_t *ajoutees, size_t *ignorees) {
    file_requetes_t requetes = {0};
    size_t nb_ajoutees = 0, nb_ignorees = 0, ligne = 0;
    if (ajoutees != NULL) *ajoutees = 0;
    if (ignorees != NULL) *ignorees = 0;
    if (reg == NULL || utilisateur == NULL || journal == NULL) return BC_ERREUR_PARAMETRE;
    reg_compte_t *compte = registre_compte(reg, utilisateur);
    if (compte == NULL || compte == &reg->comptes[0]) return BC_ERREUR_COMPTE;
    int res = file_requetes_charger(&requetes, journal, &ligne);
    if (res == FILE_REQUETES_ERREUR_FICHIER) return BC_ERREUR_FICHIER;
    if (res == FILE_REQUETES_ERREUR_MEMOIRE) return BC_ERREUR_MEMOIRE;
    if (res != FILE_REQUETES_SUCCES) return BC_ERREUR_FORMAT;
    res = BC_SUCCES;
    for (const certif_demande_t *d; res == BC_SUCCES && (d = file_requetes_consulter(&requetes)) != NULL;
         file_requetes_retirer(&requetes)) {
        int r = registre_soumettre(reg, utilisateur, d);
        if (r == BC_SUCCES) nb_ajoutees++;
        else if (r == BC_ERREUR_REFUSEE) nb_ignorees++;   /* deja soumise : relecture du journal */
        else res = r;
    }
    file_requetes_liberer(&requetes);
    if (ajoutees != NULL) *ajoutees = nb_ajoutees;
    if (ignorees != NULL) *ignorees = nb_ignorees;
    return res;
}

int registre_miner(registre_t *reg, char mineur[BC_NOM_TAILLE], size_t *nb_tx, size_t *refusees) {
    bc_transaction_t retenues[BC_MAX_TX];
    bool acceptee[BC_MAX_TX];
    size_t n = 0;
    if (nb_tx != NULL) *nb_tx = 0;
    if (refusees != NULL) *refusees = 0;
    if (reg == NULL) return BC_ERREUR_PARAMETRE;
    if (reg->nb_file == 0) return BC_ERREUR_FILE_VIDE;
    if (bc_verifier(&reg->chaine, NULL, NULL) != BC_SUCCES) return BC_ERREUR_INTEGRITE;

    /* le mineur est tire au hasard parmi les utilisateurs */
    reg_compte_t *gagnant = &reg->comptes[1 + aleatoire(reg) % REG_NB_UTILISATEURS];
    size_t examinees = reg->nb_file < BC_MAX_TX ? reg->nb_file : BC_MAX_TX;
    for (size_t i = 0; i < examinees; i++) {   /* verification, dans l'ordre de la file */
        acceptee[i] = bc_transaction_acceptable(&reg->chaine, retenues, n, &reg->file[i]);
        if (acceptee[i]) retenues[n++] = reg->file[i];
    }
    if (n > 0) {
        int res = bc_ajouter_bloc(&reg->chaine, retenues, n, gagnant->nom, maintenant(reg));
        if (res != BC_SUCCES) return res;   /* rien n'a ete modifie */
    }
    for (size_t i = 0; i < examinees; i++) {   /* remboursement des transactions refusees */
        if (acceptee[i]) continue;
        reg_compte_t *client = registre_compte(reg, reg->file[i].emetteur);
        if (client != NULL) client->solde += reg->file[i].montant;
        reg->comptes[0].solde -= reg->file[i].montant;
    }
    memmove(reg->file, reg->file + examinees, (reg->nb_file - examinees) * sizeof *reg->file);
    reg->nb_file -= examinees;
    if (refusees != NULL) *refusees = examinees - n;
    if (n == 0) return BC_ERREUR_REFUSEE;
    if (reg->comptes[0].solde >= reg->recompense) {   /* retribution du mineur par l'Institution */
        reg->comptes[0].solde -= reg->recompense;
        gagnant->solde += reg->recompense;
    }
    if (mineur != NULL) strcpy(mineur, gagnant->nom);
    if (nb_tx != NULL) *nb_tx = n;
    return BC_SUCCES;
}

void registre_afficher_comptes(const registre_t *reg, FILE *sortie) {
    for (int i = 0; i <= REG_NB_UTILISATEURS; i++)
        fprintf(sortie, "%-12s %6" PRId64 " tokens  %s\n", reg->comptes[i].nom, reg->comptes[i].solde,
                reg->comptes[i].email);
    fprintf(sortie, "Transactions en attente : %zu ; blocs : %zu\n", reg->nb_file, reg->chaine.nb);
}

/* ---------- fichier du registre ---------- */

static int ecrire_tx(FILE *f, const bc_transaction_t *tx) {
    char requete[CERTIF_LIGNE_MAX];
    bc_ligne_requete(&tx->demande, requete);
    return fprintf(f, "TX %s %s %" PRId64 " %s %s\n", tx->emetteur, tx->email, tx->montant, tx->txid, requete) >= 0;
}

int registre_sauver(const registre_t *reg, const char *fichier) {
    char temporaire[FILENAME_MAX];
    if (reg == NULL || fichier == NULL || fichier[0] == '\0') return BC_ERREUR_PARAMETRE;
    snprintf(temporaire, sizeof temporaire, "%s.tmp", fichier);
    FILE *f = fopen(temporaire, "w");
    if (f == NULL) return BC_ERREUR_FICHIER;
    const blockchain_t *bc = &reg->chaine;
    int ok = fprintf(f, "DIYPG-REGISTRE 2\nPARAMETRES %u %" PRId64 " %" PRId64 " %" PRIu64 "\nCOMPTES %d\n",
                     bc->difficulte, reg->cout, reg->recompense, reg->alea, 1 + REG_NB_UTILISATEURS) >= 0;
    for (int i = 0; ok && i <= REG_NB_UTILISATEURS; i++)
        ok = fprintf(f, "COMPTE %s %s %" PRId64 "\n", reg->comptes[i].nom, reg->comptes[i].email,
                     reg->comptes[i].solde) >= 0;
    ok = ok && fprintf(f, "BLOCS %zu\n", bc->nb) >= 0;
    for (size_t i = 0; ok && i < bc->nb; i++) {
        const bc_bloc_t *b = &bc->blocs[i];
        ok = fprintf(f, "BLOC %" PRIu32 " %" PRId64 " %s %s %" PRIu64 " %s %zu %s\n", b->index, b->horodatage,
                     b->hash_precedent, b->racine_merkle, b->nonce, b->mineur, b->nb_tx, b->hash) >= 0;
        for (size_t t = 0; ok && t < b->nb_tx; t++) ok = ecrire_tx(f, &b->tx[t]);
    }
    ok = ok && fprintf(f, "FILE %zu\n", reg->nb_file) >= 0;
    for (size_t i = 0; ok && i < reg->nb_file; i++) ok = ecrire_tx(f, &reg->file[i]);
    ok = ok && fprintf(f, "FIN\n") >= 0 && !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (ok) {
        remove(fichier);   /* rename ne remplace pas un fichier existant sous Windows */
        ok = rename(temporaire, fichier) == 0;
    }
    if (!ok) remove(temporaire);
    return ok ? BC_SUCCES : BC_ERREUR_FICHIER;
}

static int lire_ligne(FILE *f, char ligne[REG_LIGNE_MAX]) {
    if (fgets(ligne, REG_LIGNE_MAX, f) == NULL) return 0;
    size_t n = strlen(ligne);
    if (n == 0 || ligne[n - 1] != '\n') return 0;   /* ligne trop longue ou fichier tronque */
    ligne[--n] = '\0';
    if (n > 0 && ligne[n - 1] == '\r') ligne[--n] = '\0';
    return 1;
}

static int hash_lisible(const char *hex) {
    return strlen(hex) == DIGEST_HEX_TAILLE - 1 && hex[strspn(hex, "0123456789abcdef")] == '\0';
}

/*
 * "TX <emetteur> <email> <montant> <txid> <code> <date> <id> <type> <E> <N> <digest>".
 * Les champs sont lus tels quels, sans recalcul : c'est bc_verifier qui detecte une alteration.
 */
static int lire_tx(const char *ligne, bc_transaction_t *tx) {
    char emetteur[BC_NOM_TAILLE], email[BC_EMAIL_TAILLE], txid[DIGEST_HEX_TAILLE], code[4], id[NAME_MAX_SIZE + 1], type[6];
    char digest[DIGEST_HEX_TAILLE];
    int64_t montant, date;
    uint64_t e, n;
    int fin = 0;
    if (sscanf(ligne, "TX %32s %63s %" SCNd64 " %64s %3s %" SCNd64 " %32s %5s %" SCNx64 " %" SCNx64 " %64s%n",
               emetteur, email, &montant, txid, code, &date, id, type, &e, &n, digest, &fin) != 11 ||
        ligne[fin] != '\0') return 0;
    if (!table_identifiant_valide(emetteur) || !bc_email_valide(email) || !table_identifiant_valide(id) || montant < 0 ||
        !hash_lisible(txid) || !hash_lisible(digest)) return 0;
    memset(tx, 0, sizeof *tx);
    if (strcmp(type, "crypt") == 0) tx->demande.type = CLEF_CRYPT;
    else if (strcmp(type, "sign") == 0) tx->demande.type = CLEF_SIGN;
    else return 0;
    if (strcmp(code, certif_code(CERTIF_DECLARATION, tx->demande.type)) == 0) tx->demande.action = CERTIF_DECLARATION;
    else if (strcmp(code, certif_code(CERTIF_REVOCATION, tx->demande.type)) == 0) tx->demande.action = CERTIF_REVOCATION;
    else return 0;
    strcpy(tx->emetteur, emetteur);
    strcpy(tx->email, email);
    tx->montant = montant;
    strcpy(tx->txid, txid);
    tx->demande.date = date;
    strcpy(tx->demande.id, id);
    tx->demande.publique = (rsaKey_t){ e, n };
    strcpy(tx->demande.digest, digest);
    return 1;
}

static int charger_flux(FILE *f, registre_t *reg) {
    char ligne[REG_LIGNE_MAX], nom[BC_NOM_TAILLE], email[BC_EMAIL_TAILLE];
    unsigned difficulte;
    int nb_comptes, fin = 0;
    uint64_t nb_blocs, nb_file, nb_tx;   /* SCNu64 plutot que %zu : lu correctement par MinGW sous Windows */
    if (!lire_ligne(f, ligne) || strcmp(ligne, "DIYPG-REGISTRE 2") != 0) return BC_ERREUR_FORMAT;
    if (!lire_ligne(f, ligne) ||
        sscanf(ligne, "PARAMETRES %u %" SCNd64 " %" SCNd64 " %" SCNu64 "%n",
               &difficulte, &reg->cout, &reg->recompense, &reg->alea, &fin) != 4 || ligne[fin] != '\0' ||
        difficulte > BC_DIFFICULTE_MAX || reg->cout < 0 || reg->recompense < 0) return BC_ERREUR_FORMAT;
    if (!lire_ligne(f, ligne) || sscanf(ligne, "COMPTES %d", &nb_comptes) != 1 ||
        nb_comptes != 1 + REG_NB_UTILISATEURS) return BC_ERREUR_FORMAT;
    for (int i = 0; i < nb_comptes; i++) {
        fin = 0;
        if (!lire_ligne(f, ligne) ||
            sscanf(ligne, "COMPTE %32s %63s %" SCNd64 "%n", nom, email, &reg->comptes[i].solde, &fin) != 3 ||
            ligne[fin] != '\0' || !table_identifiant_valide(nom) || !bc_email_valide(email)) return BC_ERREUR_FORMAT;
        strcpy(reg->comptes[i].nom, nom);
        strcpy(reg->comptes[i].email, email);
    }
    if (strcmp(reg->comptes[0].nom, REG_INSTITUTION) != 0) return BC_ERREUR_FORMAT;
    if (!lire_ligne(f, ligne) || sscanf(ligne, "BLOCS %" SCNu64, &nb_blocs) != 1 || nb_blocs == 0 ||
        nb_blocs > UINT32_MAX || nb_blocs > SIZE_MAX / sizeof(bc_bloc_t)) return BC_ERREUR_FORMAT;
    reg->chaine.difficulte = difficulte;
    reg->chaine.blocs = calloc((size_t)nb_blocs, sizeof *reg->chaine.blocs);
    if (reg->chaine.blocs == NULL) return BC_ERREUR_MEMOIRE;
    reg->chaine.capacite = (size_t)nb_blocs;
    for (size_t i = 0; i < nb_blocs; i++) {
        bc_bloc_t *b = &reg->chaine.blocs[i];
        char prec[DIGEST_HEX_TAILLE], racine[DIGEST_HEX_TAILLE], hash[DIGEST_HEX_TAILLE];
        fin = 0;
        if (!lire_ligne(f, ligne) ||
            sscanf(ligne, "BLOC %" SCNu32 " %" SCNd64 " %64s %64s %" SCNu64 " %32s %" SCNu64 " %64s%n", &b->index,
                   &b->horodatage, prec, racine, &b->nonce, nom, &nb_tx, hash, &fin) != 8 ||
            ligne[fin] != '\0' || nb_tx > BC_MAX_TX || !hash_lisible(prec) || !hash_lisible(racine) ||
            !hash_lisible(hash) || !table_identifiant_valide(nom)) return BC_ERREUR_FORMAT;
        strcpy(b->hash_precedent, prec);
        strcpy(b->racine_merkle, racine);
        strcpy(b->hash, hash);
        strcpy(b->mineur, nom);
        b->nb_tx = (size_t)nb_tx;
        for (size_t t = 0; t < b->nb_tx; t++)
            if (!lire_ligne(f, ligne) || !lire_tx(ligne, &b->tx[t])) return BC_ERREUR_FORMAT;
        reg->chaine.nb++;
    }
    if (!lire_ligne(f, ligne) || sscanf(ligne, "FILE %" SCNu64, &nb_file) != 1 || nb_file > SIZE_MAX / 2)
        return BC_ERREUR_FORMAT;
    for (size_t i = 0; i < nb_file; i++) {
        bc_transaction_t tx;
        if (!lire_ligne(f, ligne) || !lire_tx(ligne, &tx)) return BC_ERREUR_FORMAT;
        int res = mettre_en_file(reg, &tx);
        if (res != BC_SUCCES) return res;
    }
    if (!lire_ligne(f, ligne) || strcmp(ligne, "FIN") != 0) return BC_ERREUR_FORMAT;
    return fgetc(f) == EOF ? BC_SUCCES : BC_ERREUR_FORMAT;
}

int registre_charger(registre_t *reg, const char *fichier) {
    registre_t lu;
    if (reg == NULL || fichier == NULL) return BC_ERREUR_PARAMETRE;
    FILE *f = fopen(fichier, "r");
    if (f == NULL) return BC_ERREUR_FICHIER;
    memset(&lu, 0, sizeof lu);
    int res = charger_flux(f, &lu);
    if (ferror(f)) res = BC_ERREUR_FICHIER;
    fclose(f);
    if (res != BC_SUCCES) {
        registre_liberer(&lu);
        return res;
    }
    lu.date_fixe = reg->date_fixe;
    if (lu.alea == 0) lu.alea = UINT64_C(0x9e3779b97f4a7c15);
    registre_liberer(reg);
    *reg = lu;
    return BC_SUCCES;
}
