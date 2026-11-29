#include "file_requetes.h"

struct noeud_requete_s {
    certif_demande_t demande;
    noeud_requete_t *suivant;
};

int file_requetes_ajouter(file_requetes_t *file, const certif_demande_t *demande)
{
    if (file == NULL || demande == NULL) return FILE_REQUETES_ERREUR_PARAMETRE;
    noeud_requete_t *noeud = malloc(sizeof *noeud);
    if (noeud == NULL) return FILE_REQUETES_ERREUR_MEMOIRE;
    *noeud = (noeud_requete_t){ *demande, NULL };
    if (file->fin == NULL) file->tete = noeud;
    else file->fin->suivant = noeud;
    file->fin = noeud;
    return FILE_REQUETES_SUCCES;
}

const certif_demande_t *file_requetes_consulter(const file_requetes_t *file)
{
    return file == NULL || file->tete == NULL ? NULL : &file->tete->demande;
}

bool file_requetes_retirer(file_requetes_t *file)
{
    if (file == NULL || file->tete == NULL) return false;
    noeud_requete_t *noeud = file->tete;
    file->tete = noeud->suivant;
    if (file->tete == NULL) file->fin = NULL;
    free(noeud);
    return true;
}

void file_requetes_liberer(file_requetes_t *file)
{
    while (file_requetes_retirer(file)) {}
}

enum { FIN_FICHIER = 1 };

static int lire_ligne(FILE *fichier, char *ligne, size_t capacite)
{
    size_t taille = 0;
    int c;
    while ((c = fgetc(fichier)) != EOF && c != '\n') {
        if (c == '\0' || taille == capacite - 1) return FILE_REQUETES_ERREUR_FORMAT;
        ligne[taille++] = (char)c;
    }
    if (ferror(fichier)) return FILE_REQUETES_ERREUR_FICHIER;
    if (c == EOF && taille == 0) return FIN_FICHIER;
    ligne[taille] = '\0';
    return FILE_REQUETES_SUCCES;
}

int file_requetes_charger(file_requetes_t *file, const char *chemin, size_t *ligne_erreur)
{
    if (ligne_erreur != NULL) *ligne_erreur = 0;
    if (file == NULL || chemin == NULL) return FILE_REQUETES_ERREUR_PARAMETRE;
    FILE *f = fopen(chemin, "rb");
    if (f == NULL) return FILE_REQUETES_ERREUR_FICHIER;

    file_requetes_t temporaire = {0};
    char ligne[CERTIF_LIGNE_MAX + 1];
    size_t numero = 1;
    int res;
    while ((res = lire_ligne(f, ligne, sizeof ligne)) == FILE_REQUETES_SUCCES) {
        certif_demande_t demande;
        if (!certif_lire_ligne(ligne, &demande)) {
            res = FILE_REQUETES_ERREUR_FORMAT;
            break;
        }
        res = file_requetes_ajouter(&temporaire, &demande);
        if (res != FILE_REQUETES_SUCCES) break;
        numero++;
    }
    int fermeture = fclose(f);
    if (res == FIN_FICHIER && fermeture == 0) {
        file_requetes_liberer(file);
        *file = temporaire;
        return FILE_REQUETES_SUCCES;
    }
    file_requetes_liberer(&temporaire);
    if (res == FILE_REQUETES_ERREUR_FORMAT && ligne_erreur != NULL) *ligne_erreur = numero;
    return res == FIN_FICHIER ? FILE_REQUETES_ERREUR_FICHIER : res;
}
