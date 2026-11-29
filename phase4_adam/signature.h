#ifndef SIGNATURE_ADAM_H
#define SIGNATURE_ADAM_H

#include "../phase3_nada/interpreteur.h"

/* signtext <filein> <keyid> <fileout> [<clef_crypt>] */
int cmd_signtext(table_clefs_t *table, int argc, char **argv);

/* verifysign <filein> <filesign> <keyid> [<clef_crypt>] */
int cmd_verifysign(table_clefs_t *table, int argc, char **argv);

#endif
