/// \file menu_registre.h
/// \author Nada ARABA
/// \brief Phase 5 : menu de la boucle principale du registre (sujet : « un menu permet de creer une
///        nouvelle transaction d'un utilisateur vers l'Institution »).
#ifndef MENU_REGISTRE_H
#define MENU_REGISTRE_H

#include "registre.h"

/*
 * Boucle du menu : comptes, nouvelle transaction (requetes certify / revoke du journal), minage,
 * affichage de la chaine ou d'un bloc, verification d'integrite, recherche du proprietaire d'une clef,
 * clefs d'un utilisateur, etat d'une clef. Les reponses sont lues sur entree (clavier ou script).
 * Le registre est enregistre dans `fichier` a la sortie (choix 0 ou fin de l'entree).
 * journal : fichier propose par defaut pour les requetes. Retourne le resultat de l'enregistrement.
 */
int registre_menu(registre_t *reg, const char *fichier, const char *journal, FILE *entree, FILE *sortie);

/*
 * Charge le registre depuis `fichier` s'il existe, sinon en cree un neuf, puis affiche un avertissement
 * si la chaine chargee est alteree. Retourne BC_SUCCES ou l'erreur de chargement.
 */
int registre_ouvrir(registre_t *reg, const char *fichier, FILE *sortie);

#endif
