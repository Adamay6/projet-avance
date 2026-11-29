#include <ctype.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#endif
#include "signature.h"
#include "../phase1_loann/base64.h"
#include "../phase2_nada/gmp_rsa.h"
#include "../phase3_nada/commandes_nada.h"
#include "../phase4_digest/digest.h"

#define DIGEST_CHIFFRE_TAILLE (DIGEST_TAILLE / BLOCK_SIZE * RSA_BLOC_CHIFFRE_TAILLE)
#define SIGNATURE_MAX (DIGEST_CHIFFRE_TAILLE / BLOCK_SIZE * RSA_BLOC_CHIFFRE_TAILLE)
#define SIGNATURE_BASE64_MAX (4u * ((SIGNATURE_MAX + 2u) / 3u))

static int lire_clef(const table_clefs_t *table, const char *ref, type_clef_t type,
                     bool privee, rsaKey_t *clef) {
    entree_clef_t entree;
    int res = table_resoudre(table, ref, &entree);
    if (res != CMD_SUCCES) return res;
    if (entree.type != type) return CMD_ERREUR_TYPE;
    if (privee && !entree.a_priv) return CMD_ERREUR_PAS_DE_PRIVEE;
    *clef = privee ? entree.priv : entree.pub;
    return cle_bloc_valide(clef) ? CMD_SUCCES : RSA_ERREUR_CLE;
}

/* Chaque bloc RSA occupe 8 octets, poids faible en premier. */
static int appliquer_rsa(const uint8_t *entree, size_t taille, const rsaKey_t *clef,
                         uint8_t *sortie) {
    for (size_t i = 0; i < taille; i += BLOCK_SIZE, sortie += RSA_BLOC_CHIFFRE_TAILLE) {
        uint64_t bloc;
        int res = chiffrer_bloc_gmp(entree + i, clef, &bloc);
        if (res != RSA_SUCCES) return res;
        convertInt2uchar((uint32_t)bloc, sortie);
        convertInt2uchar((uint32_t)(bloc >> 32), sortie + BLOCK_SIZE);
    }
    return CMD_SUCCES;
}

static int inverser_rsa(const uint8_t *entree, size_t taille, const rsaKey_t *clef,
                        uint8_t *sortie) {
    for (size_t i = 0; i < taille; i += RSA_BLOC_CHIFFRE_TAILLE, sortie += BLOCK_SIZE) {
        const uint8_t *bloc = entree + i;
        uint64_t entier = convert_4byte2int(bloc) |
                          ((uint64_t)convert_4byte2int(bloc + BLOCK_SIZE) << 32);
        int res = dechiffrer_bloc_gmp(entier, clef, sortie);
        if (res == RSA_ERREUR_CHIFFRE) return CMD_ERREUR_SIGNATURE;
        if (res != RSA_SUCCES) return res;
    }
    return CMD_SUCCES;
}

/* La signature va dans un nouveau fichier pour protéger le document d'origine. */
static FILE *creer_fichier_signature(const char *chemin) {
#ifdef _WIN32
    /* Certaines versions de la bibliothèque C de Windows refusent le mode "wbx". */
    int fd = _open(chemin, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return NULL;
    FILE *f = _fdopen(fd, "wb");
    if (f == NULL) {
        _close(fd);
        remove(chemin);
    }
    return f;
#else
    return fopen(chemin, "wbx");
#endif
}

static int ecrire_signature(const char *chemin, const uint8_t *signature, size_t taille) {
    size_t taille_base64;
    char *base64 = base64_encode(signature, taille, &taille_base64);
    if (base64 == NULL) return CMD_ERREUR_MEMOIRE;

    FILE *f = creer_fichier_signature(chemin);
    int res = RSA_ERREUR_FICHIER;
    if (f != NULL) {
        bool ecrit = fwrite(base64, 1, taille_base64, f) == taille_base64;
        if (fclose(f) == 0 && ecrit) res = CMD_SUCCES;
        else remove(chemin);
    }
    free(base64);
    return res;
}

static int lire_signature(const char *chemin, uint8_t *signature, size_t taille) {
    char base64[SIGNATURE_BASE64_MAX];
    size_t attendus = 4u * ((taille + 2u) / 3u), lus = 0;
    FILE *f = fopen(chemin, "rb");
    if (f == NULL) return RSA_ERREUR_FICHIER;

    int c;
    while ((c = fgetc(f)) != EOF) {
        if (isspace(c)) continue;
        if (lus == attendus) break;
        base64[lus++] = (char)c;
    }
    bool erreur = ferror(f) != 0;
    if (fclose(f) != 0 || erreur) return RSA_ERREUR_FICHIER;
    if (c != EOF || lus != attendus) return CMD_ERREUR_SIGNATURE;

    size_t taille_binaire;
    uint8_t *binaire = base64_decode(base64, lus, &taille_binaire);
    if (binaire == NULL) return CMD_ERREUR_SIGNATURE;
    bool valide = taille_binaire == taille;
    if (valide) memcpy(signature, binaire, taille);
    free(binaire);
    return valide ? CMD_SUCCES : CMD_ERREUR_SIGNATURE;
}

static int verifier_arguments(table_clefs_t *table, int argc, char **argv) {
    if (table == NULL || argv == NULL) return RSA_ERREUR_PARAMETRE;
    if (argc != 4 && argc != 5) return CMD_ERREUR_SYNTAXE;
    for (int i = 1; i < argc; i++) {
        if (argv[i] == NULL) return CMD_ERREUR_SYNTAXE;
    }
    return CMD_SUCCES;
}

int cmd_signtext(table_clefs_t *table, int argc, char **argv) {
    int res = verifier_arguments(table, argc, argv);
    if (res != CMD_SUCCES) return res;

    rsaKey_t sign, crypt;
    res = lire_clef(table, argv[2], CLEF_SIGN, true, &sign);
    if (res != CMD_SUCCES) return res;
    if (argc == 5) {
        res = lire_clef(table, argv[4], CLEF_CRYPT, false, &crypt);
        if (res != CMD_SUCCES) return res;
    }

    uint8_t digest[DIGEST_TAILLE], chiffre[DIGEST_CHIFFRE_TAILLE], signature[SIGNATURE_MAX];
    res = digest_fichier(argv[1], digest);
    if (res != RSA_SUCCES) return res;
    const uint8_t *a_signer = digest;
    size_t taille = sizeof digest;
    if (argc == 5) {
        res = appliquer_rsa(digest, sizeof digest, &crypt, chiffre);
        if (res != CMD_SUCCES) return res;
        a_signer = chiffre;
        taille = sizeof chiffre;
    }
    res = appliquer_rsa(a_signer, taille, &sign, signature);
    if (res != CMD_SUCCES) return res;
    return ecrire_signature(argv[3], signature, taille / BLOCK_SIZE * RSA_BLOC_CHIFFRE_TAILLE);
}

int cmd_verifysign(table_clefs_t *table, int argc, char **argv) {
    int res = verifier_arguments(table, argc, argv);
    if (res != CMD_SUCCES) return res;

    rsaKey_t sign, crypt;
    res = lire_clef(table, argv[3], CLEF_SIGN, false, &sign);
    if (res != CMD_SUCCES) return res;
    if (argc == 5) {
        res = lire_clef(table, argv[4], CLEF_CRYPT, true, &crypt);
        if (res != CMD_SUCCES) return res;
    }

    uint8_t digest[DIGEST_TAILLE], recu[DIGEST_TAILLE];
    uint8_t signature[SIGNATURE_MAX], chiffre[DIGEST_CHIFFRE_TAILLE];
    size_t taille = argc == 5 ? sizeof signature : sizeof chiffre;
    res = lire_signature(argv[2], signature, taille);
    if (res != CMD_SUCCES) return res;
    if (argc == 5) {
        res = inverser_rsa(signature, taille, &sign, chiffre);
        if (res != CMD_SUCCES) return res;
        res = inverser_rsa(chiffre, sizeof chiffre, &crypt, recu);
    } else {
        res = inverser_rsa(signature, taille, &sign, recu);
    }
    if (res != CMD_SUCCES) return res;
    res = digest_fichier(argv[1], digest);
    if (res != RSA_SUCCES) return res;
    return memcmp(digest, recu, sizeof digest) == 0 ? CMD_SUCCES : CMD_ERREUR_SIGNATURE;
}
