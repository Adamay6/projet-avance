/// \file test_integration.c
/// \author Nada ARABA
/// \brief Tests d'integration des phases 1 a 5 : trois utilisateurs echangent des fichiers chiffres et signes
///        et font certifier leurs clefs, en passant par les modules de chaque phase (echange de clefs
///        publiques, pieces jointes en Base64, signatures, registre des clefs).
///
/// Modules traverses : clefs GMP et fichiers par blocs (phase 2), Base64 et clefs publiques (phases 1 et 2),
/// crypt / uncrypt / savepub et contacts (phase 3), signtext / verifysign et certify / revoke (phase 4),
/// registre des clefs : file, minage, recherche du proprietaire, revocation, integrite (phase 5).
/// Le script de commandes de l'interprete complet est rejoue a part (phase3_interprete/tests/scenario.txt).
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../phase1_nada/phase1/phase1.h"
#include "../phase1_adam/chiffrement.h"
#include "../phase1_loann/base64.h"
#include "../phase2_nada/gmp_rsa.h"
#include "../phase2_loann/base64_v2.h"
#include "../phase3_nada/commandes_nada.h"
#include "../phase3_adam/contacts.h"
#include "../phase4_adam/signature.h"
#include "../phase4_digest/certification.h"
#include "../phase5_blockchain/registre.h"
#include "../console_utf8.h"
#include "bilan.h"   /* format commun des tests */


/* Un utilisateur : ses clefs (table de l'interprete) et son annuaire de contacts. */
typedef struct {
    entree_clef_t clefs[4];
    table_clefs_t table;
    annuaire_contacts_t contacts;
} utilisateur_t;

static void utilisateur_init(utilisateur_t *u) {
    memset(u, 0, sizeof *u);
    contacts_initialiser(&u->contacts);
    u->table = (table_clefs_t){ u->clefs, 0, 4, &u->contacts };
}

/* Equivalent de "newkeys <id> <type>" sans passer par l'interprete : clefs GMP. */
static int newkeys(utilisateur_t *u, const char *id, type_clef_t type, unsigned bits) {
    entree_clef_t *e = &u->clefs[u->table.nb];
    if (u->table.nb == u->table.capacite || gen_keys_gmp(&e->pub, &e->priv, bits) != RSA_SUCCES) return 0;
    snprintf(e->id, sizeof e->id, "%s", id);
    e->type = type;
    e->a_priv = true;
    u->table.nb++;
    return 1;
}

/* Recoit un fichier de savepub et range la clef dans un contact (equivalent de addkeys). */
static int recevoir_clef(utilisateur_t *u, const char *fichier, const char *contact, const char *id_cle) {
    rsaKey_t cle;
    char type[PUBKEY_TYPE_TAILLE];
    if (import_pubkey_b64(fichier, &cle, type) != 0) return CONTACTS_ERREUR_FORMAT;
    if (contacts_trouver(&u->contacts, contact) == NULL &&
        contacts_ajouter(&u->contacts, contact, "", "", "") != CONTACTS_SUCCES) return CONTACTS_ERREUR_PARAMETRE;
    return contacts_ajouter_cle(&u->contacts, contact, id_cle,
                               strcmp(type, "sign") == 0 ? CONTACT_SIGN : CONTACT_CRYPT, &cle);
}

/* Appelle une commande de l'interprete : cmd(table, "nom", a1, a2, a3). */
static int executer(commande_t cmd, utilisateur_t *u, const char *nom,
                    const char *a1, const char *a2, const char *a3) {
    char *argv[4] = { (char *)nom, (char *)a1, (char *)a2, (char *)a3 };
    int argc = a3 != NULL ? 4 : 3;
    return cmd(&u->table, argc, argv);
}

static int ecrire_fichier(const char *chemin, const uint8_t *donnees, size_t taille) {
    FILE *f = fopen(chemin, "wb");
    if (f == NULL) return 0;
    int ok = fwrite(donnees, 1, taille, f) == taille;
    return fclose(f) == 0 && ok;
}

static int fichiers_egaux(const char *a, const char *b) {
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    int egaux = fa != NULL && fb != NULL, ca, cb;
    while (egaux) {
        ca = fgetc(fa);
        cb = fgetc(fb);
        if (ca != cb) egaux = 0;
        if (ca == EOF || cb == EOF) break;
    }
    if (fa != NULL) fclose(fa);
    if (fb != NULL) fclose(fb);
    return egaux;
}

/* Bob envoie un fichier a Alice : crypt avec la clef du contact, Base64 pour le mail,
 * puis Alice repasse en binaire et dechiffre. Renvoie 1 si Alice retrouve exactement le fichier. */
static int envoyer(utilisateur_t *expediteur, const char *ref_destinataire,
                   utilisateur_t *destinataire, const char *clef_destinataire, const char *clair) {
    return executer(cmd_crypt, expediteur, "crypt", clair, "envoi.bin", ref_destinataire) == RSA_SUCCES &&
           file_to_base64_v2("envoi.bin", "piece_jointe.b64") == 0 &&                       /* bin-2b64 */
           base64_to_file_v2("piece_jointe.b64", "recu.bin") == 0 &&                       /* b64-2bin */
           executer(cmd_uncrypt, destinataire, "uncrypt", "recu.bin", "recu.txt", clef_destinataire) == RSA_SUCCES &&
           fichiers_egaux(clair, "recu.txt");
}

static void test_echange(utilisateur_t *alice, utilisateur_t *bob, utilisateur_t *charlie) {
    /* 1. Chacun cree ses clefs et publie sa clef publique avec savepub. */
    VERIF(newkeys(alice, "perso", CLEF_CRYPT, 28) && newkeys(alice, "signature", CLEF_SIGN, 28));
    VERIF(newkeys(bob, "bob", CLEF_CRYPT, 28));
    VERIF(newkeys(charlie, "charlie", CLEF_CRYPT, 28));
    VERIF(executer(cmd_savepub, alice, "savepub", "perso", "alice_perso.b64", NULL) == CMD_SUCCES);
    VERIF(executer(cmd_savepub, alice, "savepub", "signature", "alice_signature.b64", NULL) == CMD_SUCCES);
    VERIF(executer(cmd_savepub, bob, "savepub", "bob", "bob.b64", NULL) == CMD_SUCCES);

    /* 2. Bob range la clef d'Alice dans son contact "alice" ; Alice range celle de Bob. */
    VERIF(recevoir_clef(bob, "alice_perso.b64", "alice", "perso") == CONTACTS_SUCCES);
    VERIF(recevoir_clef(alice, "bob.b64", "bob", "travail") == CONTACTS_SUCCES);

    /* 3. Echanges dans les deux sens, tailles variees (cahier des charges : 0, 1, 3, 4, 5, 1000, binaire). */
    static const size_t tailles[] = { 0, 1, 3, 4, 5, 1000, 4099, 100003 };
    static uint8_t donnees[100003];
    for (size_t i = 0; i < sizeof donnees; i++) donnees[i] = (uint8_t)(i * 31u + (i >> 8));
    for (size_t i = 0; i < sizeof tailles / sizeof tailles[0]; i++) {
        VERIF(ecrire_fichier("message.bin", donnees, tailles[i]));
        VERIF(envoyer(bob, "alice", alice, "perso", "message.bin"));          /* contact seul (une clef) */
        VERIF(envoyer(alice, "bob/travail", bob, "bob", "message.bin"));      /* contact/clef */
    }
    const char texte[] = "Rendez-vous à 14h, salle « Turing » — été 2026 ✓\n";
    VERIF(ecrire_fichier("message.txt", (const uint8_t *)texte, sizeof texte - 1));   /* UTF-8 */
    VERIF(envoyer(bob, "alice/perso", alice, "perso", "message.txt"));

    /* 4. Un tiers ne peut pas lire un message qui ne lui est pas destine. */
    VERIF(executer(cmd_crypt, bob, "crypt", "message.txt", "pour_alice.bin", "alice") == RSA_SUCCES);
    int r = executer(cmd_uncrypt, charlie, "uncrypt", "pour_alice.bin", "lu_par_charlie.txt", "charlie");
    VERIF(r != RSA_SUCCES || !fichiers_egaux("message.txt", "lu_par_charlie.txt"));

    /* 5. Piece jointe abimee pendant l'envoi : jamais le bon clair en sortie. */
    VERIF(file_to_base64_v2("pour_alice.bin", "abimee.b64") == 0);
    FILE *f = fopen("abimee.b64", "r+b");
    VERIF(f != NULL);
    if (f != NULL) {
        int c;
        VERIF(fseek(f, 40, SEEK_SET) == 0 && (c = fgetc(f)) != EOF);
        VERIF(fseek(f, 40, SEEK_SET) == 0 && fputc(c == 'A' ? 'B' : 'A', f) != EOF);
        VERIF(fclose(f) == 0);
    }
    if (base64_to_file_v2("abimee.b64", "abimee.bin") == 0) {
        r = executer(cmd_uncrypt, alice, "uncrypt", "abimee.bin", "abimee.txt", "perso");
        VERIF(r != RSA_SUCCES || !fichiers_egaux("message.txt", "abimee.txt"));
    }

    /* 6. Le type voyage avec la clef : une clef sign recue ne sert pas a chiffrer. */
    VERIF(recevoir_clef(bob, "alice_signature.b64", "alice", "signature") == CONTACTS_SUCCES);
    VERIF(executer(cmd_crypt, bob, "crypt", "message.txt", "x.bin", "alice/signature") == CMD_ERREUR_TYPE);
    VERIF(executer(cmd_crypt, bob, "crypt", "message.txt", "x.bin", "alice") == CMD_ERREUR_AMBIGU);   /* 2 clefs */
    VERIF(envoyer(bob, "alice/perso", alice, "perso", "message.txt"));
    VERIF(executer(cmd_uncrypt, bob, "uncrypt", "pour_alice.bin", "x.txt", "alice/perso") == CMD_ERREUR_PAS_DE_PRIVEE);
}

#define DATE 1700000000

static int signer(utilisateur_t *u, const char *fichier, const char *clef, const char *signature, const char *pour) {
    char *argv[5] = { "signtext", (char *)fichier, (char *)clef, (char *)signature, (char *)pour };
    remove(signature);   /* signtext exige un fichier de sortie libre */
    return cmd_signtext(&u->table, pour != NULL ? 5 : 4, argv);
}

static int verifier(utilisateur_t *u, const char *fichier, const char *signature, const char *clef, const char *privee) {
    char *argv[5] = { "verifysign", (char *)fichier, (char *)signature, (char *)clef, (char *)privee };
    return cmd_verifysign(&u->table, privee != NULL ? 5 : 4, argv);
}

/* Phase 4 : Alice signe, Bob verifie avec la clef publique sign recue d'Alice (contact alice/signature). */
static void test_signatures(utilisateur_t *alice, utilisateur_t *bob, utilisateur_t *charlie) {
    VERIF(signer(alice, "message.txt", "signature", "message.sig", NULL) == CMD_SUCCES);
    VERIF(verifier(bob, "message.txt", "message.sig", "alice/signature", NULL) == CMD_SUCCES);

    /* document modifie d'un seul octet : signature rejetee */
    const char modifie[] = "Rendez-vous à 15h, salle « Turing » — été 2026 ✓\n";
    VERIF(ecrire_fichier("message_modifie.txt", (const uint8_t *)modifie, sizeof modifie - 1));
    VERIF(verifier(bob, "message_modifie.txt", "message.sig", "alice/signature", NULL) == CMD_ERREUR_SIGNATURE);

    /* mauvaise clef de signature, ou clef de chiffrement a la place d'une clef sign */
    VERIF(newkeys(charlie, "signe", CLEF_SIGN, 28));
    VERIF(executer(cmd_savepub, charlie, "savepub", "signe", "charlie_signe.b64", NULL) == CMD_SUCCES);
    VERIF(recevoir_clef(bob, "charlie_signe.b64", "charlie", "signe") == CONTACTS_SUCCES);
    VERIF(verifier(bob, "message.txt", "message.sig", "charlie/signe", NULL) == CMD_ERREUR_SIGNATURE);
    VERIF(verifier(bob, "message.txt", "message.sig", "alice/perso", NULL) == CMD_ERREUR_TYPE);

    /* digest chiffre pour Bob (sa clef publique crypt) puis signe : seul Bob peut verifier */
    VERIF(signer(alice, "message.txt", "signature", "message_bob.sig", "bob/travail") == CMD_SUCCES);
    VERIF(verifier(bob, "message.txt", "message_bob.sig", "alice/signature", "bob") == CMD_SUCCES);
    VERIF(recevoir_clef(charlie, "alice_signature.b64", "alice", "signature") == CONTACTS_SUCCES);
    VERIF(verifier(charlie, "message.txt", "message_bob.sig", "alice/signature", "charlie") != CMD_SUCCES);

    /* document chiffre puis signe (sujet : « avec un document chiffre on agit de la meme maniere ») */
    VERIF(executer(cmd_crypt, alice, "crypt", "message.txt", "pour_bob.bin", "bob/travail") == RSA_SUCCES);
    VERIF(signer(alice, "pour_bob.bin", "signature", "pour_bob.sig", NULL) == CMD_SUCCES);
    VERIF(verifier(bob, "pour_bob.bin", "pour_bob.sig", "alice/signature", NULL) == CMD_SUCCES);
    VERIF(executer(cmd_uncrypt, bob, "uncrypt", "pour_bob.bin", "pour_bob.txt", "bob") == RSA_SUCCES);
    VERIF(fichiers_egaux("message.txt", "pour_bob.txt"));
}

static int64_t total_tokens(const registre_t *reg) {
    int64_t total = 0;
    for (int i = 0; i <= REG_NB_UTILISATEURS; i++) total += reg->comptes[i].solde;
    return total;
}

static void verifier_reimportation(registre_t *reg, const char *journal, size_t attendues) {
    size_t ajoutees = 0, ignorees = 0;
    size_t en_attente = reg->nb_file, blocs = reg->chaine.nb;
    int64_t solde_alice = reg->comptes[1].solde;
    int64_t solde_institution = reg->comptes[0].solde;
    VERIF(registre_importer(reg, "user1", journal, &ajoutees, &ignorees) == BC_SUCCES);
    VERIF(ajoutees == 0 && ignorees == attendues);
    VERIF(reg->nb_file == en_attente && reg->chaine.nb == blocs);
    VERIF(reg->comptes[1].solde == solde_alice && reg->comptes[0].solde == solde_institution);
}

/* Phase 5 : Alice (user1) fait certifier ses clefs ; Bob consulte le registre avant de s'en servir. */
static void test_registre(utilisateur_t *alice, utilisateur_t *bob) {
    registre_t ac, relu = {0};   /* autorite de certification commune */
    const char *journal = "journal_alice.txt";
    char mineur[BC_NOM_TAILLE];
    size_t ajoutees = 0, ignorees = 0, nb_tx = 0, refusees = 0;
    bc_etat_clef_t etat;
    rsaKey_t recue;
    remove(journal);
    remove("journal_charlie.txt");
    if (!VERIF(registre_initialiser(&ac, BC_DIFFICULTE, 2026) == BC_SUCCES)) return;
    const int64_t total = total_tokens(&ac);

    VERIF(certif_requete(&alice->table, "perso", CERTIF_DECLARATION, journal, DATE, NULL) == CMD_SUCCES);
    VERIF(certif_requete(&alice->table, "signature", CERTIF_DECLARATION, journal, DATE + 1, NULL) == CMD_SUCCES);
    VERIF(registre_importer(&ac, "user1", journal, &ajoutees, NULL) == BC_SUCCES && ajoutees == 2);

    /* usurpation : Charlie (user3) declare la clef publique d'Alice sous son nom */
    entree_clef_t usurpee = alice->clefs[0];
    snprintf(usurpee.id, sizeof usurpee.id, "%s", "faux");
    usurpee.a_priv = false;
    table_clefs_t table_charlie = { &usurpee, 1, 1, NULL };
    VERIF(certif_requete(&table_charlie, "faux", CERTIF_DECLARATION, "journal_charlie.txt", DATE + 2, NULL) == CMD_SUCCES);
    VERIF(registre_importer(&ac, "user3", "journal_charlie.txt", &ajoutees, NULL) == BC_SUCCES && ajoutees == 1);
    VERIF(registre_miner(&ac, mineur, &nb_tx, &refusees) == BC_SUCCES && nb_tx == 2 && refusees == 1);
    VERIF(ac.comptes[3].solde == 100 + (strcmp(mineur, "user3") == 0 ? REG_RECOMPENSE : 0));   /* rembourse */

    /* Bob verifie que la clef recue par mail appartient a Alice et qu'elle est valide */
    VERIF(contacts_resoudre(&bob->contacts, "alice/perso", CONTACT_CRYPT, &recue) == CONTACTS_SUCCES);
    VERIF(bc_etat_clef(&ac.chaine, &recue, &etat) == 1);
    VERIF(strcmp(etat.proprietaire, "user1") == 0 && strcmp(etat.keyid, "perso") == 0 && !etat.revoquee);
    VERIF(etat.date_creation == DATE && etat.type == CLEF_CRYPT);
    VERIF(contacts_resoudre(&bob->contacts, "alice/signature", CONTACT_SIGN, &recue) == CONTACTS_SUCCES);
    VERIF(bc_etat_clef(&ac.chaine, &recue, &etat) == 1 && etat.type == CLEF_SIGN && strcmp(etat.proprietaire, "user1") == 0);

    /* Les deux révocations restent en file quand le registre est fermé. */
    VERIF(certif_requete(&alice->table, "perso", CERTIF_REVOCATION, journal, DATE + 10, NULL) == CMD_SUCCES);
    VERIF(certif_requete(&alice->table, "signature", CERTIF_REVOCATION, journal, DATE + 11, NULL) == CMD_SUCCES);
    VERIF(registre_importer(&ac, "user1", journal, &ajoutees, &ignorees) == BC_SUCCES);
    VERIF(ajoutees == 2 && ignorees == 2 && ac.nb_file == 2);

    if (VERIF(registre_sauver(&ac, "registre_en_attente.txt") == BC_SUCCES) &&
        VERIF(registre_initialiser(&relu, BC_DIFFICULTE, 1) == BC_SUCCES) &&
        VERIF(registre_charger(&relu, "registre_en_attente.txt") == BC_SUCCES)) {
        VERIF(relu.chaine.nb == ac.chaine.nb);
        VERIF(relu.comptes[1].solde == ac.comptes[1].solde && relu.comptes[0].solde == ac.comptes[0].solde);
        if (VERIF(relu.nb_file == 2 && ac.nb_file == 2)) {
            for (size_t i = 0; i < relu.nb_file; i++)
                VERIF(strcmp(relu.file[i].txid, ac.file[i].txid) == 0);
        }
        verifier_reimportation(&relu, journal, 4);

        VERIF(registre_miner(&relu, mineur, &nb_tx, &refusees) == BC_SUCCES && nb_tx == 2 && refusees == 0);
        const bc_bloc_t *bloc = bc_dernier(&relu.chaine);
        VERIF(relu.nb_file == 0 && relu.chaine.nb == 3);
        if (VERIF(bloc != NULL && bloc->nb_tx == 2 && ac.nb_file == 2)) {
            const char *codes[] = {"RCK", "RSK"};
            for (size_t i = 0; i < bloc->nb_tx; i++) {
                const bc_transaction_t *tx = &bloc->tx[i];
                VERIF(strcmp(tx->txid, ac.file[i].txid) == 0);
                VERIF(strcmp(certif_code(tx->demande.action, tx->demande.type), codes[i]) == 0);
            }
        }
        VERIF(bc_verifier(&relu.chaine, NULL, NULL) == BC_SUCCES);
        VERIF(total_tokens(&relu) == total);

        /* Après redémarrage, Bob retrouve les deux révocations. */
        if (VERIF(registre_sauver(&relu, "registre_integration.txt") == BC_SUCCES) &&
            VERIF(registre_charger(&relu, "registre_integration.txt") == BC_SUCCES)) {
            verifier_reimportation(&relu, journal, 4);
            VERIF(registre_miner(&relu, NULL, NULL, NULL) == BC_ERREUR_FILE_VIDE);
            VERIF(bc_verifier(&relu.chaine, NULL, NULL) == BC_SUCCES && relu.chaine.nb == 3);
            VERIF(contacts_resoudre(&bob->contacts, "alice/perso", CONTACT_CRYPT, &recue) == CONTACTS_SUCCES &&
                  bc_etat_clef(&relu.chaine, &recue, &etat) == 1 && etat.revoquee && etat.date_revocation == DATE + 10);
            VERIF(contacts_resoudre(&bob->contacts, "alice/signature", CONTACT_SIGN, &recue) == CONTACTS_SUCCES &&
                  bc_etat_clef(&relu.chaine, &recue, &etat) == 1 && etat.revoquee && etat.date_revocation == DATE + 11);
        }
    }
    registre_liberer(&relu);
    registre_liberer(&ac);
}

/* Les contacts sauvegardes puis recharges (section d'Adam pour save/load) servent toujours a chiffrer. */
static void test_sauvegarde_contacts(utilisateur_t *alice, utilisateur_t *bob) {
    FILE *f = fopen("contacts_bob.bin", "wb");
    VERIF(f != NULL);
    if (f == NULL) return;
    VERIF(contacts_sauver(f, &bob->contacts) == CONTACTS_SUCCES);
    VERIF(fclose(f) == 0);

    utilisateur_t bob_relance;   /* nouvelle session : clefs identiques, annuaire relu depuis le fichier */
    utilisateur_init(&bob_relance);
    bob_relance.clefs[0] = bob->clefs[0];
    bob_relance.table.nb = 1;
    f = fopen("contacts_bob.bin", "rb");
    VERIF(f != NULL);
    if (f != NULL) {
        VERIF(contacts_charger(f, &bob_relance.contacts) == CONTACTS_SUCCES);
        VERIF(fclose(f) == 0);
    }
    VERIF(contacts_nombre(&bob_relance.contacts) == contacts_nombre(&bob->contacts));
    VERIF(envoyer(&bob_relance, "alice/perso", alice, "perso", "message.txt"));
    VERIF(executer(cmd_crypt, &bob_relance, "crypt", "message.txt", "x.bin", "alice/signature") == CMD_ERREUR_TYPE);
    contacts_liberer(&bob_relance.contacts);
}

int main(void) {
    static utilisateur_t alice, bob, charlie;
    initialiser_console_utf8();
    init_log();
    utilisateur_init(&alice);
    utilisateur_init(&bob);
    utilisateur_init(&charlie);
    test_echange(&alice, &bob, &charlie);
    test_sauvegarde_contacts(&alice, &bob);
    test_signatures(&alice, &bob, &charlie);
    test_registre(&alice, &bob);
    contacts_liberer(&alice.contacts);
    contacts_liberer(&bob.contacts);
    contacts_liberer(&charlie.contacts);
    base64_cleanup();
    close_log();
    return bilan_final("Integration - phases 1 a 5");
}
