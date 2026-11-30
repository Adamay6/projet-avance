/// \file test_cles.c
/// \author Nada ARABA
/// \brief Tests de la phase 1.0 : génération, affichage, sauvegarde / chargement, chiffrement d'un octet
///
/// Utilisation :   ./test_cles            (utilise MAX_PRIME = 10000)
///                 ./test_cles 50000      (autre borne pour les nombres premiers)
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include "../rsa_common_header.h"
#include "phase1.h"
#include <errno.h>
#include <limits.h>
#include "../../console_utf8.h"
#include "../../tests/bilan.h"   /* format commun des tests */

#define NOM_BILAN "Phase 1 - clefs"

static int argument(const char *texte, uint64_t min, uint64_t max, uint64_t *n){
  char *fin;
  if (texte[0]<'0' || texte[0]>'9') return 0;
  errno=0;
  unsigned long long valeur=strtoull(texte,&fin,10);
  if (errno==ERANGE || *fin!='\0' || valeur<min || valeur>max) return 0;
  *n=(uint64_t)valeur;
  return 1;
}

static int egales(const rsaKey_t *a, const rsaKey_t *b){
  return a->E == b->E && a->N == b->N;
}

int main(int argc, char *argv[]){
  initialiser_console_utf8();
  uint64_t max_prime = MAX_PRIME;
  uint64_t graine=(unsigned)time(NULL);
  if (argc>3 || (argc>1 && !argument(argv[1],20,MAX_PRIME_PHASE1,&max_prime)) ||
      (argc>2 && !argument(argv[2],0,UINT_MAX,&graine))){
    fprintf(stderr,"usage : %s [max_prime entre 20 et 65536] [graine]\n",argv[0]);
    return 2;
  }

  srand((unsigned) graine);   // sans srand, rand() donne les MÊMES clefs à chaque lancement
  init_log();

  /* ---- 1. génération et affichage d'une paire ---- */
  printf("=== 1. Génération d'une paire de clefs (nombres premiers < %" PRIu64 ") ===\n", max_prime);
  keyPair_t kp;
  if (!VERIF(gen_keypair(&kp, max_prime) == 0)){
    close_log();
    return bilan_final(NOM_BILAN);
  }
  print_keypair_hex(&kp);

  /* ---- 2. sauvegarde puis rechargement ---- */
  printf("=== 2. Sauvegarde et rechargement ===\n");
  const char *fichier = "cles_test.key";
  keyPair_t relue;
  if (VERIF(save_keypair(fichier, &kp) == 0) && VERIF(load_keypair(fichier, &relue) == 0))
    VERIF(egales(&kp.pubKey, &relue.pubKey) && egales(&kp.privKey, &relue.privKey));
  // fichier inexistant : doit être refusé proprement, sans planter
  keyPair_t bidon;
  VERIF(load_keypair("fichier_qui_n_existe_pas.key", &bidon) != 0);

  /* ---- 3. chiffrement / déchiffrement d'un caractère UTF-8 ---- */
  // 'é' en UTF-8 = 2 octets : 0xC3 0xA9. On chiffre chaque octet séparément (phase 1).
  printf("=== 3. Chiffrer / déchiffrer le caractère 'é' (octets 0xC3 0xA9) ===\n");
  const uint8_t e_accent[2] = {0xC3, 0xA9};
  for (int i = 0; i < 2; i++){
    uint64_t c = puissance_mod_n(e_accent[i], kp.pubKey.E,  kp.pubKey.N);   // C = M^E mod N
    uint64_t m = puissance_mod_n(c,           kp.privKey.E, kp.privKey.N);  // M = C^D mod N
    printf("octet 0x%02X -> chiffré %" PRIu64 " -> déchiffré 0x%02" PRIX64 "\n", e_accent[i], c, m);
    VERIF(m == e_accent[i]);
  }

  /* ---- 4. boucle sur de nombreuses paires de clefs ---- */
  printf("=== 4. Boucle : 1000 paires de clefs x les 256 valeurs d'un octet ===\n");
  for (int i = 0; i < 1000; i++){   /* un controle par paire */
    keyPair_t k = {{0, 0}, {0, 0}};
    int octet = 256;
    if (gen_keypair(&k, max_prime) == 0)
      for (octet = 0; octet < 256; octet++){
        uint64_t c = puissance_mod_n(octet, k.pubKey.E,  k.pubKey.N);
        uint64_t m = puissance_mod_n(c,     k.privKey.E, k.privKey.N);
        if (m != (uint64_t) octet) break;   // une paire fausse suffit, on passe a la suivante
      }
    else octet = -1;
    if (!VERIF(octet == 256))
      fprintf(stderr, "  paire N=%" PRIu64 " E=%" PRIu64 " D=%" PRIu64 " (octet %d)\n",
              k.pubKey.N, k.pubKey.E, k.privKey.E, octet);
  }

  close_log();
  return bilan_final(NOM_BILAN);
}
