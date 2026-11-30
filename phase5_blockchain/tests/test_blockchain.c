/// \file test_blockchain.c
/// \author Nada ARABA
/// \brief Tests de la phase 5 : Genesis, minage, integrite, transactions, comptes, registre, menu.
///        Laisse registre_reference.txt pour une verification independante par le lanceur Python.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../bc.h"
#include "../registre.h"
#include "../menu_registre.h"
#include "../../phase1_nada/phase1/phase1.h"
#include "../../phase1_loann/base64.h"
#include "../../phase3_interprete/interprete.h"
#include "../../tests/bilan.h"   /* format commun des tests */


#define DATE 1700000000
#define DIFFICULTE 4

/* Clefs de test (seule la partie publique est archivee). */
static entree_clef_t clefs[] = {
    { "perso", CLEF_CRYPT, { 0x10001, 0x3c7725984e7b9fa1ULL }, { 0x8b0ab136bf8f801ULL, 0x3c7725984e7b9fa1ULL }, true },
    { "signature", CLEF_SIGN, { 0x10001, 0x2f1b5a3c9d0e1f23ULL }, { 0x123457, 0x2f1b5a3c9d0e1f23ULL }, true },
    { "travail", CLEF_CRYPT, { 0x10001, 0x1d4c3b2a19087f65ULL }, { 0x654321, 0x1d4c3b2a19087f65ULL }, true },
};
static table_clefs_t table = { clefs, 3, 3, NULL };

/* Requete certify / revoke lue comme le fait la phase 5 (journal + certif_lire_ligne). */
static certif_demande_t requete(const char *keyid, certif_action_t action, int64_t date) {
    certif_demande_t d;
    char ligne[CERTIF_LIGNE_MAX + 2];
    memset(&d, 0, sizeof d);
    remove("requete_unique.txt");
    if (certif_requete(&table, keyid, action, "requete_unique.txt", (time_t)date, NULL) != CMD_SUCCES) return d;
    FILE *f = fopen("requete_unique.txt", "r");
    if (f != NULL && fgets(ligne, sizeof ligne, f) != NULL) certif_lire_ligne(ligne, &d);
    if (f != NULL) fclose(f);
    return d;
}

static blockchain_t copie(const blockchain_t *bc) {
    blockchain_t c = *bc;
    c.blocs = malloc(bc->capacite * sizeof *c.blocs);
    if (c.blocs != NULL) memcpy(c.blocs, bc->blocs, bc->nb * sizeof *c.blocs);
    else c.nb = c.capacite = 0;
    return c;
}

/* Raison de la premiere alteration detectee (NULL si la chaine est intacte). */
static const char *raison(const blockchain_t *bc, size_t *bloc) {
    const char *r = NULL;
    return bc_verifier(bc, bloc, &r) == BC_SUCCES ? NULL : r;
}

static void remine(bc_bloc_t *b, unsigned difficulte) {
    bc_bloc_racine(b, b->racine_merkle);
    for (b->nonce = 0;; b->nonce++) {
        bc_bloc_hash(b, b->hash);
        if (bc_hash_valide(b->hash, difficulte)) break;
    }
}

static void test_genesis_et_minage(void) {
    blockchain_t bc;
    bc_transaction_t tx[2];
    VERIF(bc_initialiser(&bc, DIFFICULTE, DATE) == BC_SUCCES);
    VERIF(bc.nb == 1 && bc.blocs[0].index == 0 && bc.blocs[0].nonce == 0 && bc.blocs[0].nb_tx == 0);
    VERIF(strcmp(bc.blocs[0].hash_precedent, "0000000000000000000000000000000000000000000000000000000000000000") == 0);
    /* racine du Genesis : SHA-256 de "Genesis" */
    VERIF(strcmp(bc.blocs[0].racine_merkle, "81ddc8d248b2dccdd3fdd5e84f0cad62b08f2d10b57f9a831c13451e5c5c80a5") == 0);
    VERIF(bc_verifier(&bc, NULL, NULL) == BC_SUCCES);
    VERIF(bc_initialiser(&bc, BC_DIFFICULTE_MAX + 1, DATE) == BC_ERREUR_PARAMETRE);
    VERIF(bc_initialiser(&bc, DIFFICULTE, DATE) == BC_SUCCES);

    certif_demande_t d1 = requete("perso", CERTIF_DECLARATION, DATE + 1);
    certif_demande_t d2 = requete("signature", CERTIF_DECLARATION, DATE + 2);
    VERIF(bc_transaction_creer(&tx[0], "user1", "user1@diypg.fr", 10, &d1) == BC_SUCCES);
    VERIF(bc_transaction_creer(&tx[1], "user2", "user2@diypg.fr", 10, &d2) == BC_SUCCES);
    VERIF(bc_transaction_creer(&tx[1], "user 2", "user2@diypg.fr", 10, &d2) == BC_ERREUR_PARAMETRE);
    VERIF(bc_transaction_creer(&tx[1], "user2", "user2@diypg.fr", -1, &d2) == BC_ERREUR_PARAMETRE);
    /* identite de l'emetteur : adresse mail obligatoire et valide */
    VERIF(bc_transaction_creer(&tx[1], "user2", "sans-arobase", 10, &d2) == BC_ERREUR_PARAMETRE);
    VERIF(bc_transaction_creer(&tx[1], "user2", NULL, 10, &d2) == BC_ERREUR_PARAMETRE);
    VERIF(bc_email_valide("asterix@gaule.fr") && bc_email_valide("a@b"));
    VERIF(!bc_email_valide("@gaule.fr") && !bc_email_valide("asterix@") && !bc_email_valide("a@b@c") &&
          !bc_email_valide("aste rix@gaule.fr") && !bc_email_valide("") && !bc_email_valide(NULL));
    VERIF(bc_transaction_creer(&tx[1], "user2", "user2@diypg.fr", 10, &d2) == BC_SUCCES);
    VERIF(strlen(tx[0].txid) == 64 && strcmp(tx[0].txid, tx[1].txid) != 0);
    VERIF(bc_ajouter_bloc(&bc, tx, 2, "user3", DATE + 10) == BC_SUCCES);
    VERIF(bc_ajouter_bloc(&bc, tx, 0, "user3", DATE + 10) == BC_ERREUR_PARAMETRE);
    VERIF(bc_ajouter_bloc(&bc, tx, BC_MAX_TX + 1, "user3", DATE + 10) == BC_ERREUR_PARAMETRE);
    const bc_bloc_t *b = bc_dernier(&bc);
    VERIF(bc.nb == 2 && b->index == 1 && strcmp(b->hash_precedent, bc.blocs[0].hash) == 0);
    VERIF(strncmp(b->hash, "0000", 4) == 0 && bc_hash_valide(b->hash, DIFFICULTE));   /* bloc mine */
    VERIF(strcmp(b->mineur, "user3") == 0 && b->nb_tx == 2);
    VERIF(bc_verifier(&bc, NULL, NULL) == BC_SUCCES);

    /* chaque alteration est detectee, au bon bloc */
    size_t bloc = 99;
    blockchain_t c = copie(&bc);
    strcpy(c.blocs[1].tx[0].emetteur, "user4");
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "transaction modifiee") == 0 && bloc == 1);
    bc_transaction_hash(&c.blocs[1].tx[0], c.blocs[1].tx[0].txid);   /* transaction recalculee */
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "racine de Merkle incorrecte") == 0);
    bc_bloc_racine(&c.blocs[1], c.blocs[1].racine_merkle);           /* racine recalculee */
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "hash du bloc incorrect") == 0);
    bc_bloc_hash(&c.blocs[1], c.blocs[1].hash);                       /* hash recalcule sans miner */
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "bloc non mine (difficulte)") == 0);
    free(c.blocs);

    /* l'adresse de l'emetteur fait partie du hash : la remplacer (usurpation d'identite) est detecte */
    c = copie(&bc);
    strcpy(c.blocs[1].tx[0].email, "asterix@gmail.com");
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "transaction modifiee") == 0 && bloc == 1);
    free(c.blocs);

    c = copie(&bc);
    c.blocs[1].tx[1].demande.publique.E = 3;   /* requete falsifiee, tout le reste recalcule et re-mine */
    bc_transaction_hash(&c.blocs[1].tx[1], c.blocs[1].tx[1].txid);
    remine(&c.blocs[1], DIFFICULTE);
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "requete modifiee") == 0 && bloc == 1);
    free(c.blocs);

    c = copie(&bc);
    c.blocs[0].nonce = 1;
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "Genesis modifie") == 0 && bloc == 0);
    free(c.blocs);

    /* bloc supprime au milieu : le chainage (ou la numerotation) ne correspond plus */
    bc_transaction_t tx3;
    certif_demande_t d3 = requete("travail", CERTIF_DECLARATION, DATE + 3);
    VERIF(bc_transaction_creer(&tx3, "user1", "user1@diypg.fr", 10, &d3) == BC_SUCCES);
    VERIF(bc_ajouter_bloc(&bc, &tx3, 1, "user5", DATE + 20) == BC_SUCCES);
    VERIF(bc_verifier(&bc, NULL, NULL) == BC_SUCCES && bc.nb == 3);
    c = copie(&bc);
    c.blocs[1] = c.blocs[2];
    c.nb = 2;
    VERIF(raison(&c, &bloc) != NULL && bloc == 1);
    c.blocs[1].index = 1;
    VERIF(raison(&c, &bloc) != NULL && strcmp(raison(&c, &bloc), "chainage des hash rompu") == 0);
    free(c.blocs);
    bc_liberer(&bc);
}

static void test_regles(void) {
    blockchain_t bc;
    bc_transaction_t declare, autre, revoque, revoque_autre, redeclare, rejeu, retenues[2];
    VERIF(bc_initialiser(&bc, 2, DATE) == BC_SUCCES);
    certif_demande_t dd = requete("perso", CERTIF_DECLARATION, DATE + 1);
    certif_demande_t dr = requete("perso", CERTIF_REVOCATION, DATE + 5);
    certif_demande_t dd2 = requete("perso", CERTIF_DECLARATION, DATE + 9);
    VERIF(bc_transaction_creer(&declare, "user1", "user1@diypg.fr", 10, &dd) == BC_SUCCES);
    VERIF(bc_transaction_creer(&autre, "user2", "user2@diypg.fr", 10, &dd2) == BC_SUCCES);
    VERIF(bc_transaction_creer(&revoque, "user1", "user1@diypg.fr", 10, &dr) == BC_SUCCES);
    VERIF(bc_transaction_creer(&revoque_autre, "user2", "user2@diypg.fr", 10, &dr) == BC_SUCCES);
    VERIF(bc_transaction_creer(&redeclare, "user1", "user1@diypg.fr", 10, &dd2) == BC_SUCCES);
    VERIF(bc_transaction_creer(&rejeu, "user3", "user3@diypg.fr", 10, &dd) == BC_SUCCES);   /* meme requete */

    VERIF(!bc_transaction_acceptable(&bc, NULL, 0, &revoque));            /* revoquer avant de declarer */
    VERIF(bc_transaction_acceptable(&bc, NULL, 0, &declare));
    retenues[0] = declare;
    VERIF(!bc_transaction_acceptable(&bc, retenues, 1, &autre));          /* meme clef, deja declaree */
    VERIF(!bc_transaction_acceptable(&bc, retenues, 1, &rejeu));          /* rejeu */
    VERIF(!bc_transaction_acceptable(&bc, retenues, 1, &revoque_autre));  /* seul le proprietaire revoque */
    VERIF(bc_transaction_acceptable(&bc, retenues, 1, &revoque));         /* declaration puis revocation */
    VERIF(bc_ajouter_bloc(&bc, &declare, 1, "user2", DATE + 2) == BC_SUCCES);
    VERIF(!bc_transaction_acceptable(&bc, NULL, 0, &declare));            /* deja archivee */
    VERIF(bc_transaction_acceptable(&bc, NULL, 0, &revoque));
    VERIF(bc_ajouter_bloc(&bc, &revoque, 1, "user4", DATE + 6) == BC_SUCCES);
    VERIF(!bc_transaction_acceptable(&bc, NULL, 0, &redeclare));          /* clef revoquee : pas de retour */
    VERIF(!bc_transaction_acceptable(&bc, NULL, 0, &revoque));
    bc_transaction_t altere = declare;
    altere.montant = 0;                                                   /* txid plus coherent */
    VERIF(!bc_transaction_acceptable(&bc, NULL, 0, &altere));

    bc_etat_clef_t etat;
    VERIF(bc_etat_clef(&bc, &clefs[0].pub, &etat) == 1);
    VERIF(etat.revoquee && strcmp(etat.proprietaire, "user1") == 0 && strcmp(etat.keyid, "perso") == 0);
    VERIF(etat.date_creation == DATE + 1 && etat.date_revocation == DATE + 5);
    VERIF(etat.bloc_creation == 1 && etat.bloc_revocation == 2 && etat.type == CLEF_CRYPT);
    VERIF(bc_etat_clef(&bc, &clefs[1].pub, &etat) == 0 && !etat.declaree);
    FILE *f = fopen("clefs_user1.txt", "w+");
    VERIF(f != NULL && bc_afficher_clefs(&bc, "user1", f) == 1 && bc_afficher_clefs(&bc, "user2", f) == 0);
    if (f != NULL) fclose(f);
    bc_liberer(&bc);
}

static int64_t total_tokens(const registre_t *reg) {
    int64_t total = 0;
    for (int i = 0; i <= REG_NB_UTILISATEURS; i++) total += reg->comptes[i].solde;
    return total;
}

static void test_registre(void) {
    registre_t reg, relu;
    char mineur[BC_NOM_TAILLE];
    size_t nb_tx, refusees, ajoutees, ignorees;
    VERIF(registre_initialiser(&reg, DIFFICULTE, 12345) == BC_SUCCES);
    reg.date_fixe = DATE;
    VERIF(reg.comptes[0].solde == 1000 && strcmp(reg.comptes[0].nom, "Institution") == 0);
    VERIF(strcmp(reg.comptes[0].email, "institution@diypg.fr") == 0 && strcmp(reg.comptes[1].email, "user1@diypg.fr") == 0);
    VERIF(registre_modifier_email(&reg, "user1", "alice@exemple.fr") == BC_SUCCES);
    VERIF(registre_modifier_email(&reg, "user1", "pas une adresse") == BC_ERREUR_PARAMETRE);
    VERIF(registre_modifier_email(&reg, "inconnu", "x@y.fr") == BC_ERREUR_COMPTE);
    VERIF(strcmp(reg.comptes[1].email, "alice@exemple.fr") == 0);
    for (int i = 1; i <= REG_NB_UTILISATEURS; i++) VERIF(reg.comptes[i].solde == 100);
    const int64_t total = total_tokens(&reg);
    VERIF(registre_miner(&reg, mineur, &nb_tx, &refusees) == BC_ERREUR_FILE_VIDE);

    /* journal ecrit par certify / revoke, importe pour user1 */
    remove("journal_user1.txt");
    VERIF(certif_requete(&table, "perso", CERTIF_DECLARATION, "journal_user1.txt", DATE + 1, NULL) == CMD_SUCCES);
    VERIF(certif_requete(&table, "signature", CERTIF_DECLARATION, "journal_user1.txt", DATE + 2, NULL) == CMD_SUCCES);
    VERIF(registre_importer(&reg, "inconnu", "journal_user1.txt", &ajoutees, &ignorees) == BC_ERREUR_COMPTE);
    VERIF(registre_importer(&reg, "Institution", "journal_user1.txt", &ajoutees, &ignorees) == BC_ERREUR_COMPTE);
    VERIF(registre_importer(&reg, "user1", "journal_absent.txt", &ajoutees, &ignorees) == BC_ERREUR_FICHIER);
    VERIF(registre_importer(&reg, "user1", "journal_user1.txt", &ajoutees, &ignorees) == BC_SUCCES);
    VERIF(ajoutees == 2 && ignorees == 0 && reg.nb_file == 2);
    VERIF(reg.comptes[1].solde == 80 && reg.comptes[0].solde == 1020);    /* 2 x 10 tokens */
    VERIF(registre_importer(&reg, "user1", "journal_user1.txt", &ajoutees, &ignorees) == BC_SUCCES);
    VERIF(ajoutees == 0 && ignorees == 2 && reg.comptes[1].solde == 80); /* relecture : rien en double */

    /* user2 soumet la meme clef : refusee au minage, remboursee */
    certif_demande_t vol = requete("perso", CERTIF_DECLARATION, DATE + 3);
    VERIF(registre_soumettre(&reg, "user2", &vol) == BC_SUCCES && reg.comptes[2].solde == 90);
    VERIF(registre_soumettre(&reg, "user2", &vol) == BC_ERREUR_REFUSEE);          /* deja en file */
    reg.comptes[3].solde = 5;
    VERIF(registre_soumettre(&reg, "user3", &vol) == BC_ERREUR_REFUSEE);
    certif_demande_t trav = requete("travail", CERTIF_DECLARATION, DATE + 4);
    VERIF(registre_soumettre(&reg, "user3", &trav) == BC_ERREUR_SOLDE && reg.comptes[3].solde == 5);
    reg.comptes[3].solde = 100;
    VERIF(total_tokens(&reg) == total);

    VERIF(registre_miner(&reg, mineur, &nb_tx, &refusees) == BC_SUCCES);
    VERIF(nb_tx == 2 && refusees == 1 && reg.nb_file == 0 && reg.chaine.nb == 2);
    VERIF(strcmp(reg.chaine.blocs[1].tx[0].email, "alice@exemple.fr") == 0);   /* identite archivee */
    VERIF(reg.comptes[2].solde == 90 + 10 + (strcmp(mineur, "user2") == 0 ? 5 : 0));   /* rembourse */
    reg_compte_t *gagnant = registre_compte(&reg, mineur);
    VERIF(gagnant != NULL && gagnant != &reg.comptes[0]);
    VERIF(strcmp(reg.chaine.blocs[1].mineur, mineur) == 0);
    VERIF(total_tokens(&reg) == total);                                   /* transferts uniquement */
    VERIF(bc_verifier(&reg.chaine, NULL, NULL) == BC_SUCCES);

    /* plus de BC_MAX_TX transactions en attente : plusieurs blocs */
    for (int i = 0; i < 7; i++) {
        entree_clef_t e = { "", CLEF_SIGN, { 0x10001, 0x100000001ULL + 2u * (uint64_t)i }, { 3, 5 }, true };
        snprintf(e.id, sizeof e.id, "k%d", i);
        table_clefs_t t = { &e, 1, 1, NULL };
        remove("journal_k.txt");
        VERIF(certif_requete(&t, e.id, CERTIF_DECLARATION, "journal_k.txt", DATE + 100 + i, NULL) == CMD_SUCCES);
        VERIF(registre_importer(&reg, "user4", "journal_k.txt", &ajoutees, NULL) == BC_SUCCES && ajoutees == 1);
    }
    VERIF(reg.nb_file == 7 && reg.comptes[4].solde <= 100 - 70 + 5 * 3);
    VERIF(registre_miner(&reg, mineur, &nb_tx, &refusees) == BC_SUCCES && nb_tx == BC_MAX_TX && reg.nb_file == 2);
    VERIF(registre_miner(&reg, mineur, &nb_tx, &refusees) == BC_SUCCES && nb_tx == 2 && reg.nb_file == 0);
    VERIF(reg.chaine.nb == 4 && bc_verifier(&reg.chaine, NULL, NULL) == BC_SUCCES);
    VERIF(total_tokens(&reg) == total);

    /* revocation par user1 puis toutes refusees : aucun bloc */
    remove("journal_rev.txt");
    VERIF(certif_requete(&table, "perso", CERTIF_REVOCATION, "journal_rev.txt", DATE + 200, NULL) == CMD_SUCCES);
    VERIF(registre_importer(&reg, "user2", "journal_rev.txt", &ajoutees, NULL) == BC_SUCCES);   /* pas proprietaire */
    VERIF(registre_miner(&reg, mineur, &nb_tx, &refusees) == BC_ERREUR_REFUSEE && refusees == 1 && reg.chaine.nb == 4);
    VERIF(registre_importer(&reg, "user1", "journal_rev.txt", &ajoutees, NULL) == BC_SUCCES && ajoutees == 1);
    VERIF(registre_miner(&reg, mineur, &nb_tx, &refusees) == BC_SUCCES && reg.chaine.nb == 5);
    bc_etat_clef_t etat;
    VERIF(bc_etat_clef(&reg.chaine, &clefs[0].pub, &etat) && etat.revoquee && strcmp(etat.proprietaire, "user1") == 0);
    VERIF(total_tokens(&reg) == total);

    /* sauvegarde et rechargement */
    VERIF(registre_sauver(&reg, "registre_test.txt") == BC_SUCCES);
    VERIF(registre_initialiser(&relu, DIFFICULTE, 1) == BC_SUCCES);
    VERIF(registre_charger(&relu, "registre_test.txt") == BC_SUCCES);
    VERIF(relu.chaine.nb == reg.chaine.nb && relu.nb_file == reg.nb_file && relu.alea == reg.alea);
    /* hash, racines et identifiants couvrent tout le contenu (pas de memcmp : octets de remplissage) */
    for (size_t i = 0; i < reg.chaine.nb && i < relu.chaine.nb; i++) {
        const bc_bloc_t *a = &reg.chaine.blocs[i], *b = &relu.chaine.blocs[i];
        VERIF(strcmp(a->hash, b->hash) == 0 && strcmp(a->racine_merkle, b->racine_merkle) == 0 &&
              a->nonce == b->nonce && a->horodatage == b->horodatage && a->nb_tx == b->nb_tx);
        for (size_t t = 0; t < a->nb_tx && t < b->nb_tx; t++)
            VERIF(strcmp(a->tx[t].txid, b->tx[t].txid) == 0 && strcmp(a->tx[t].demande.digest, b->tx[t].demande.digest) == 0);
    }
    for (int i = 0; i <= REG_NB_UTILISATEURS; i++)
        VERIF(strcmp(relu.comptes[i].nom, reg.comptes[i].nom) == 0 && relu.comptes[i].solde == reg.comptes[i].solde &&
              strcmp(relu.comptes[i].email, reg.comptes[i].email) == 0);
    VERIF(bc_verifier(&relu.chaine, NULL, NULL) == BC_SUCCES);
    VERIF(registre_sauver(&reg, "registre_reference.txt") == BC_SUCCES);   /* pour le lanceur Python */

    /* fichier altere : charge, mais la verification designe le bloc et le minage est bloque */
    FILE *f = fopen("registre_test.txt", "r"), *g = fopen("registre_altere.txt", "w");
    char ligne[1024];
    int remplace = 0;
    while (f != NULL && g != NULL && fgets(ligne, sizeof ligne, f) != NULL) {
        if (!remplace && strncmp(ligne, "TX user1 alice@exemple.fr 10 ", 29) == 0) { ligne[3] = 'U'; remplace = 1; }   /* user1 -> User1 */
        fputs(ligne, g);
    }
    if (f != NULL) fclose(f);
    if (g != NULL) fclose(g);
    VERIF(remplace && registre_charger(&relu, "registre_altere.txt") == BC_SUCCES);
    size_t bloc = 0;
    VERIF(raison(&relu.chaine, &bloc) != NULL && strcmp(raison(&relu.chaine, &bloc), "transaction modifiee") == 0 && bloc == 1);
    VERIF(registre_soumettre(&relu, "user5", &trav) == BC_SUCCES);
    VERIF(registre_miner(&relu, mineur, &nb_tx, &refusees) == BC_ERREUR_INTEGRITE);

    /* fichier tronque ou absent : refus, registre intact */
    f = fopen("registre_test.txt", "r");
    g = fopen("registre_tronque.txt", "w");
    for (int i = 0; f != NULL && g != NULL && i < 12 && fgets(ligne, sizeof ligne, f) != NULL; i++) fputs(ligne, g);
    if (f != NULL) fclose(f);
    if (g != NULL) fclose(g);
    VERIF(registre_charger(&relu, "registre_tronque.txt") == BC_ERREUR_FORMAT);
    VERIF(registre_charger(&relu, "registre_absent.txt") == BC_ERREUR_FICHIER);
    VERIF(relu.nb_file == 1);   /* l'etat precedent est conserve */
    registre_liberer(&relu);
    registre_liberer(&reg);
}

static int contient(const char *fichier, const char *texte) {
    static char tampon[65536];
    FILE *f = fopen(fichier, "r");
    if (f == NULL) return 0;
    size_t n = fread(tampon, 1, sizeof tampon - 1, f);
    fclose(f);
    tampon[n] = '\0';
    return strstr(tampon, texte) != NULL;
}

/* Le menu, rejoue depuis un script (comme au clavier), puis depuis l'interprete (commande registre). */
static void test_menu(void) {
    registre_t reg;
    remove("menu_journal.txt");
    remove("menu_registre.txt");
    VERIF(certif_requete(&table, "perso", CERTIF_DECLARATION, "menu_journal.txt", DATE + 1, NULL) == CMD_SUCCES);
    FILE *script = fopen("menu_script.txt", "w");
    VERIF(script != NULL);
    if (script == NULL) return;
    fputs("1\n2\nuser1\n\n3\n6\n7\n10001\n3c7725984e7b9fa1\n9\n10001\n3c7725984e7b9fa1\n8\nuser1\n"
          "5\n1\n5\n42\n9\nzz\n4\n3\n42\n11\nuser1\nalice@exemple.fr\n11\nuser1\npas valide\n"
          "10\nuser1\n10\nuser5\n10\ninconnu\n0\n", script);
    fclose(script);
    VERIF(registre_initialiser(&reg, DIFFICULTE, 7) == BC_SUCCES);
    FILE *entree = fopen("menu_script.txt", "r"), *sortie = fopen("menu_sortie.txt", "w");
    VERIF(entree != NULL && sortie != NULL);
    if (entree == NULL || sortie == NULL) return;
    VERIF(registre_ouvrir(&reg, "menu_registre.txt", sortie) == BC_SUCCES);
    VERIF(registre_menu(&reg, "menu_registre.txt", "menu_journal.txt", entree, sortie) == BC_SUCCES);
    fclose(entree);
    fclose(sortie);
    registre_liberer(&reg);
    VERIF(contient("menu_sortie.txt", "Nouveau registre : Genesis cree"));
    VERIF(contient("menu_sortie.txt", "Institution    1000 tokens"));
    VERIF(contient("menu_sortie.txt", "1 transaction(s) mise(s) en file, 0 deja soumise(s)."));
    VERIF(contient("menu_sortie.txt", "Bloc 1 mine par user"));
    VERIF(contient("menu_sortie.txt", "Integrite verifiee"));
    VERIF(contient("menu_sortie.txt", "Proprietaire : user1, clef perso (crypt), declaree au bloc 1"));
    VERIF(contient("menu_sortie.txt", "Clef valide (non revoquee)."));
    VERIF(contient("menu_sortie.txt", "perso (crypt) E=10001 N=3c7725984e7b9fa1 : declaree le"));
    VERIF(contient("menu_sortie.txt", "Erreur : bloc inexistant (0 a 1)."));
    VERIF(contient("menu_sortie.txt", "Erreur : clef invalide"));
    VERIF(contient("menu_sortie.txt", "Erreur : Aucune transaction en attente."));
    VERIF(contient("menu_sortie.txt", "Choix inconnu."));
    VERIF(contient("menu_sortie.txt", "Registre enregistre dans menu_registre.txt"));
    VERIF(contient("menu_sortie.txt", "Email de user1 : alice@exemple.fr"));
    VERIF(contient("menu_sortie.txt", "Erreur : adresse mail invalide."));
    VERIF(contient("menu_sortie.txt", "Identite de user1 : alice@exemple.fr\nClefs publiques archivees :\nperso (crypt)"));
    VERIF(contient("menu_sortie.txt", "Identite de user5 : user5@diypg.fr\nClefs publiques archivees :\n  (aucune)"));
    VERIF(contient("menu_sortie.txt", "Erreur : Utilisateur inconnu."));
    VERIF(contient("menu_sortie.txt", "user1 <user1@diypg.fr> -> Institution"));   /* transaction affichee */

    /* reouverture : registre recharge et verifie */
    VERIF(registre_initialiser(&reg, DIFFICULTE, 7) == BC_SUCCES);
    sortie = fopen("menu_sortie2.txt", "w");
    VERIF(sortie != NULL && registre_ouvrir(&reg, "menu_registre.txt", sortie) == BC_SUCCES);
    if (sortie != NULL) fclose(sortie);
    VERIF(reg.chaine.nb == 2 && contient("menu_sortie2.txt", "2 bloc(s), integrite verifiee"));
    registre_liberer(&reg);

    /* liaison avec l'interprete : certify ecrit la requete, registre l'archive */
    interprete_t it;
    interprete_initialiser(&it);
    it.requetes = "interp_journal.txt";
    remove("interp_journal.txt");
    remove("interp_registre.txt");
    char l1[] = "newkeys bureau crypt", l2[] = "certify bureau", l3[] = "registre interp_registre.txt";
    char l4[] = "registre a b";
    FILE *menu = fopen("interp_menu.txt", "w+");
    sortie = fopen("interp_sortie.txt", "w+");
    VERIF(menu != NULL && sortie != NULL);
    if (menu == NULL || sortie == NULL) return;
    fputs("2\nuser2\n\n3\n6\n0\n", menu);
    rewind(menu);
    VERIF(interprete_ligne(&it, l1, menu, sortie) == CMD_SUCCES && interprete_ligne(&it, l2, menu, sortie) == CMD_SUCCES);
    VERIF(interprete_ligne(&it, l3, menu, sortie) == BC_SUCCES);
    VERIF(interprete_ligne(&it, l4, menu, sortie) == CMD_ERREUR_SYNTAXE);
    fclose(menu);
    fclose(sortie);
    VERIF(contient("interp_sortie.txt", "1 transaction(s) mise(s) en file"));
    VERIF(contient("interp_sortie.txt", "Bloc 1 mine par user"));
    VERIF(contient("interp_sortie.txt", "Integrite verifiee"));
    VERIF(strcmp(interprete_message(BC_ERREUR_SOLDE), "Solde insuffisant.") == 0);
    VERIF(strcmp(interprete_message(CONTACTS_ERREUR_INTROUVABLE), "Contact ou clef introuvable.") == 0);
    interprete_liberer(&it);
}

int main(void) {
    init_log();
    test_genesis_et_minage();
    test_regles();
    test_registre();
    test_menu();
    base64_cleanup();
    close_log();
    return bilan_final("Phase 5 - blockchain, registre, menu");
}
