/// \file main_test_loann.c
/// \brief Programme test_base64 : lance les tests Base64 de la phase 1.3.
/// \note Format commun des tests : tests/bilan.h (une ligne ECHEC par echec, une ligne BILAN finale).
#include <stdio.h>
#include <stdlib.h>
#include "base64.h"
#include "../console_utf8.h"

int main(void) {
    initialiser_console_utf8();
    /* test_base64 affiche le bilan au format commun (tests/bilan.h) */
    return test_base64() == 1 ? EXIT_SUCCESS : EXIT_FAILURE;
}
