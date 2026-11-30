#!/usr/bin/env python3
"""Compile et teste DIYPG avec Python et GCC ou Clang."""

import argparse
import base64
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from phase2_adam.tester_phase2 import verifier_reference
from phase3_adam.tester_contacts import reference_python as verifier_contacts

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
BIN = BUILD / "bin"
EXT = ".exe" if os.name == "nt" else ""

RSA = ["phase1_nada/phase1/" + name + ".c"
       for name in ("rsa_tools", "bezout", "keys_io", "log")]
BASE64 = ["phase1_loann/base64.c", "phase1_loann/other_base64.c"]
COMMUN = RSA + ["phase1_adam/chiffrement.c"] + BASE64
GMP_RSA = ["phase2_nada/gmp_rsa.c", "phase2_nada/convert_bytes.c"]
FICHIERS_BLOCS = ["phase2_adam/chiffrement_blocs.c", "phase2_adam/fichiers_gmp.c"]
BASE64_V2 = ["phase2_loann/base64_v2.c"]
COMMANDES_NADA = ["phase3_interprete/table_clefs.c", "phase3_nada/commandes_nada.c"]
INTERPRETE = ["phase3_interprete/interprete.c"]
DIGEST = ["phase4_digest/" + nom + ".c" for nom in ("sha256", "sha256_utils", "digest", "certification")]
CONTACTS_ADAM = ["phase3_adam/contacts.c", "phase3_adam/contacts_io.c",
                 "phase3_adam/contacts_commandes.c"]
DIYPG = (RSA + GMP_RSA + FICHIERS_BLOCS + BASE64 + BASE64_V2 + COMMANDES_NADA + INTERPRETE
         + CONTACTS_ADAM + ["phase3_adam/contacts_interpreteur.c"] + DIGEST + ["phase4_adam/signature.c"]
         + ["phase5_adam/merkle.c", "phase5_adam/file_requetes.c"]
         + ["phase5_blockchain/" + nom + ".c" for nom in ("bc", "registre", "menu_registre")])
PROGRAMMES = {
    "test_phase1": COMMUN + ["phase1_adam/tests_chiffrement.c",
                           "phase1_loann/tests_base64.c",
                           "phase1_malek/phase1.c", "phase1_malek/main_phase1.c"],
    "test_cles": RSA + ["phase1_nada/phase1/test_cles.c"],
    "test_maxprime": RSA + ["phase1_nada/phase1/test_maxprime.c"],
    "test_base64": BASE64 + ["phase1_loann/tests_base64.c",
                           "phase1_loann/main_test_loann.c"],
    "test_regressions": COMMUN + ["phase1_malek/phase1.c", "tests/test_regressions.c"],
    # Ce test inclut lui-meme keys_io.c et base64.c pour simuler les erreurs.
    "test_io_errors": [RSA[0], RSA[1], RSA[3], BASE64[1], "tests/test_io_errors.c"],
    "test_gmp_rsa": RSA + GMP_RSA + ["phase2_nada/tests_gmp_rsa.c"],
    "test_fichiers_blocs": GMP_RSA + FICHIERS_BLOCS + ["phase2_adam/tests/test_fichiers_blocs.c"],
    "test_blocs_io": ["phase2_adam/tests/test_blocs_io.c"],
    "test_phase2_loann": BASE64 + GMP_RSA + FICHIERS_BLOCS +
                        ["phase2_loann/base64_v2.c", "tests/test_phase2_loann.c"],
    "test_interprete": DIYPG + ["phase3_interprete/tests/test_interprete.c"],
    "diypg": DIYPG + ["phase3_interprete/main_diypg.c"],
    "test_digest": DIYPG + ["phase4_digest/tests/test_digest.c"],
    "test_signatures": DIYPG + ["phase4_adam/tests/test_signatures.c"],
    "test_blockchain": DIYPG + ["phase5_blockchain/tests/test_blockchain.c"],
    "diypg_registre": DIYPG + ["phase5_blockchain/main_registre.c"],
    "test_phase5_adam": DIGEST + ["phase3_interprete/table_clefs.c", "phase5_adam/merkle.c",
                                "phase5_adam/file_requetes.c", "phase5_adam/tests/test_phase5_adam.c"],
    "test_integration": DIYPG + ["tests/test_integration.c"],
    "test_commandes_nada": RSA + GMP_RSA + FICHIERS_BLOCS + BASE64 + BASE64_V2 + COMMANDES_NADA
                           + CONTACTS_ADAM + ["phase3_adam/contacts_interpreteur.c",
                                              "phase3_nada/tests_commandes_nada.c"],
    "test_contacts": CONTACTS_ADAM + ["phase3_adam/contacts_interpreteur.c",
                                     "phase3_adam/tests/test_contacts.c"],
    "test_contacts_memoire": ["phase3_adam/tests/test_contacts_memoire.c"],
    "rejouer_contacts": CONTACTS_ADAM + ["phase3_adam/tests/rejouer_contacts.c"],
}
# Programmes qui ont besoin de la bibliotheque GMP.
AVEC_GMP = {"test_gmp_rsa", "test_fichiers_blocs", "test_phase2_loann", "test_commandes_nada",
            "test_integration", "test_interprete", "diypg", "test_digest", "test_signatures",
            "test_blockchain", "diypg_registre"}


def configurer_affichage_utf8():
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        ctypes.windll.kernel32.SetConsoleCP(65001)
    # Les sorties redirigees doivent aussi rester en UTF-8 sous Windows.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")


def outils_locaux():
    dossiers = [ROOT / "w64devkit" / "bin"]
    config = ROOT / "outils-locaux.txt"
    if config.is_file():
        chemin = config.read_text(encoding="utf-8-sig").strip()
        if chemin:
            dossiers.append(ROOT / chemin)
    dossiers = [str(p) for p in dossiers if p.is_dir()]
    if dossiers:
        os.environ["PATH"] = os.pathsep.join(dossiers + [os.environ.get("PATH", "")])


def compilateur():
    choix = os.environ.get("CC", "").strip()
    if choix:
        # Un chemin contenant des espaces reste un seul argument.
        chemin = choix.strip('"')
        commande = [chemin] if Path(chemin).is_file() else shlex.split(choix)
        if commande and shutil.which(commande[0]):
            return commande
        raise RuntimeError("Compilateur CC introuvable : " + choix)
    for nom in ("gcc", "clang", "cc"):
        chemin = shutil.which(nom)
        if chemin:
            return [chemin]
    raise RuntimeError("GCC ou Clang est introuvable. Voir les installations dans README.md.")


def options_gmp():
    """Renvoie les options -I et -L de GMP, prises dans GMP_PREFIX ou chez Homebrew."""
    prefixe = os.environ.get("GMP_PREFIX")
    if prefixe is None:
        brew = shutil.which("brew")
        if brew:
            resultat = subprocess.run([brew, "--prefix", "gmp"], capture_output=True,
                                      text=True, timeout=30)
            if resultat.returncode == 0:
                prefixe = resultat.stdout.strip()
    if not prefixe:
        return [], []
    prefixe = Path(prefixe.strip('"'))
    if os.name == "nt":
        # La DLL de GMP doit etre trouvee au lancement des tests.
        os.environ["PATH"] = os.pathsep.join([os.environ.get("PATH", ""), str(prefixe / "bin")])
    return ["-I", str(prefixe / "include")], ["-L", str(prefixe / "lib")]


def compiler(noms):
    cc = compilateur()
    gmp_include, gmp_lib = options_gmp() if AVEC_GMP & set(noms) else ([], [])
    subprocess.run(cc + ["--version"], check=True, timeout=30)
    BIN.mkdir(parents=True, exist_ok=True)
    for nom in noms:
        print("\nCompilation : " + nom, flush=True)
        commande = cc + ["-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                         "-finput-charset=UTF-8", "-fexec-charset=UTF-8",
                         "-I", str(ROOT)]
        if nom in AVEC_GMP:
            commande += gmp_include
        commande += [str(ROOT / source) for source in PROGRAMMES[nom]]
        if nom in AVEC_GMP:
            # Les bibliotheques viennent apres les sources pour l'editeur de liens GNU.
            commande += gmp_lib + ["-lgmp"]
        commande += ["-o", str(BIN / (nom + EXT))]
        # On recompile pour ne pas reutiliser un executable d'un autre ordinateur.
        try:
            subprocess.run(commande, cwd=ROOT, check=True, timeout=180)
        except subprocess.CalledProcessError:
            if nom in AVEC_GMP:
                print("\nGMP est-elle installee ? Voir la section phase 2 du README "
                      "(variable GMP_PREFIX).", file=sys.stderr, flush=True)
            raise


# Format commun des tests (tests/bilan.h) : une ligne BILAN par programme ou module de test.
MOTIF_BILAN = re.compile(r"^BILAN (.+) : (\d+) verifications, (\d+) echecs\.$")
BILANS = []


def noter_bilans(texte):
    for ligne in texte.splitlines():
        trouve = MOTIF_BILAN.match(ligne.strip())
        if trouve:
            BILANS.append((trouve.group(1), int(trouve.group(2)), int(trouve.group(3))))


def bilan_python(nom, verifications):
    """Verification independante faite par le lanceur, au meme format que les programmes C."""
    ligne = "BILAN %s : %d verifications, 0 echecs." % (nom, verifications)
    print(ligne, flush=True)
    noter_bilans(ligne)


def lancer(nom, dossier, *arguments, **options):
    travail = BUILD / "tests" / dossier
    travail.mkdir(parents=True, exist_ok=True)
    print("\nTest : " + nom, flush=True)
    capture = "stdout" not in options   # la sortie est relue pour le recapitulatif
    if capture:
        options["stdout"] = subprocess.PIPE
    try:
        resultat = subprocess.run([str(BIN / (nom + EXT)), *map(str, arguments)],
                                  cwd=travail, check=True, timeout=180, **options)
    except subprocess.CalledProcessError as erreur:
        if capture and erreur.stdout:
            texte = erreur.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
            print(texte, end="", flush=True)
            noter_bilans(texte)
        raise
    if capture:
        texte = resultat.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
        print(texte, end="", flush=True)
        noter_bilans(texte)
    return resultat


def recapitulatif():
    """Tableau final : un bilan par programme ou module, puis le total."""
    print("\n=== Recapitulatif des tests ===", flush=True)
    largeur = max(len(nom) for nom, _, _ in BILANS)
    for nom, verifications, echecs in BILANS:
        print("  %-*s %8d verifications, %d echecs" % (largeur, nom, verifications, echecs))
    total = sum(v for _, v, _ in BILANS)
    echecs = sum(e for _, _, e in BILANS)
    print("RECAPITULATIF : %d bilans, %d verifications, %d echecs." % (len(BILANS), total, echecs),
          flush=True)


def reference_base64():
    lancer("test_base64", "reference")
    dossier = BUILD / "tests" / "reference"
    source = (dossier / "test_source.bin").read_bytes()
    attendu = base64.b64encode(source)
    if (dossier / "test_out.b64").read_bytes() != attendu:
        raise RuntimeError("Le Base64 ne correspond pas a la reference Python.")
    controles = 1
    outil = shutil.which("base64")
    if outil:
        # L'entree standard fonctionne avec les versions GNU et macOS de base64.
        resultat = subprocess.run([outil], input=source, capture_output=True,
                                  check=True, timeout=30)
        if b"".join(resultat.stdout.split()) != attendu:
            raise RuntimeError("Le Base64 ne correspond pas a la commande du systeme.")
        controles += 1
    bilan_python("Verification Python - Base64 (Python et commande base64)", controles)


def rejouer_scenario():
    """Rejoue le script de commandes de la phase 3 et compare a la sortie attendue."""
    dossier = ROOT / "phase3_interprete" / "tests"
    resultat = lancer("diypg", "interprete", "../../../phase3_interprete/tests/scenario.txt",
                      stdout=subprocess.PIPE)
    obtenu = resultat.stdout.decode("utf-8").replace("\r\n", "\n")
    attendu = (dossier / "scenario_attendu.txt").read_text(encoding="utf-8").replace("\r\n", "\n")
    if obtenu != attendu:
        import difflib
        ecarts = difflib.unified_diff(attendu.splitlines(), obtenu.splitlines(),
                                      "attendu", "obtenu", lineterm="")
        raise RuntimeError("Le script de la phase 3 ne donne pas la sortie attendue :\n"
                           + "\n".join(ecarts))
    bilan_python("Verification Python - script rejoue de diypg", 1)


def verifier_digest(dossier):
    """Recalcule avec hashlib (independant du C) le digest d'un fichier et ceux des requetes."""
    import hashlib
    attendu = hashlib.sha256((dossier / "digest_binaire.bin").read_bytes()).hexdigest()
    if (dossier / "digest_binaire.txt").read_text(encoding="ascii") != attendu:
        raise RuntimeError("Le digest SHA-256 du fichier ne correspond pas a hashlib.")
    lignes = (dossier / "requetes_test.txt").read_text(encoding="utf-8").splitlines()
    for ligne in lignes:
        tete, digest = ligne.rsplit(" ", 1)
        if hashlib.sha256(tete.encode("utf-8")).hexdigest() != digest:
            raise RuntimeError("Digest de requete incorrect : " + ligne)
    bilan_python("Verification Python - digest SHA-256 (hashlib)", 1 + len(lignes))


def verifier_registre(chemin):
    """Recalcule avec hashlib, sans le code C, les hash du registre : blocs, transactions, Merkle."""
    import hashlib
    h = lambda texte: hashlib.sha256(texte.encode("utf-8")).hexdigest()

    def merkle(feuilles):
        niveau = list(feuilles)
        while len(niveau) > 1:
            if len(niveau) % 2:
                niveau.append(niveau[-1])
            niveau = [h(niveau[i] + niveau[i + 1]) for i in range(0, len(niveau), 2)]
        return niveau[0]

    lignes = chemin.read_text(encoding="utf-8").splitlines()
    difficulte = int(lignes[1].split()[1])
    position = next(i for i, l in enumerate(lignes) if l.startswith("BLOCS "))
    precedent, nb_tx_total = "0" * 64, 0
    nb_blocs = int(lignes[position].split()[1])
    position += 1
    for numero in range(nb_blocs):
        _, index, date, prec, racine, nonce, mineur, nb_tx, empreinte = lignes[position].split()
        position += 1
        txids = []
        for _ in range(int(nb_tx)):
            _, emetteur, email, montant, txid, requete = lignes[position].split(" ", 5)
            position += 1
            tete, digest = requete.rsplit(" ", 1)
            if h(tete) != digest or h(" ".join((emetteur, email, montant, requete))) != txid:
                raise RuntimeError("Transaction incorrecte dans le bloc %d du registre." % numero)
            txids.append(txid)
        attendue = merkle(txids) if txids else h("Genesis")
        texte = " ".join((index, date, prec, racine, nb_tx, mineur, nonce))
        if (int(index) != numero or prec != precedent or racine != attendue or h(texte) != empreinte
                or (numero > 0 and not empreinte.startswith("0" * difficulte))):
            raise RuntimeError("Bloc %d du registre incorrect." % numero)
        precedent, nb_tx_total = empreinte, nb_tx_total + len(txids)
    bilan_python("Verification Python - registre (blocs, transactions, Merkle, difficulte %d)"
                 % difficulte, nb_blocs + nb_tx_total)


def rejouer_demo():
    """Rejoue le script de demonstration (phases 1 a 5) : aucune commande en erreur, resultats attendus."""
    travail = BUILD / "tests" / "demo"
    if travail.is_symlink() or (travail.exists() and travail.resolve() != ROOT / "build" / "tests" / "demo"):
        raise RuntimeError("Le dossier de demonstration pointe ailleurs.")
    if travail.exists():
        shutil.rmtree(travail)   # signtext exige un fichier de signature libre
    resultat = lancer("diypg", "demo", "../../../tests/demo.txt", stdout=subprocess.PIPE)
    texte = resultat.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    attendus = ("Script termine : 0 commande(s) en erreur.", "Signature valide.",
                "Integrite verifiee", "revoquee le", "Identite de user1 : alice@exemple.fr")
    manquants = [a for a in attendus if a not in texte]
    if manquants:
        print(texte, end="", flush=True)
        raise RuntimeError("La demonstration ne donne pas : " + ", ".join(manquants))
    bilan_python("Verification Python - demonstration diypg (phases 1 a 5)", len(attendus))


def tester():
    print("\n=== Phase 1 ===", flush=True)
    reference_base64()
    lancer("test_cles", "cles", 10000, 20261015)
    lancer("test_phase1", "commun")
    lancer("test_regressions", "regressions")
    lancer("test_io_errors", "io")
    print("\n=== Phase 2 ===", flush=True)
    lancer("test_gmp_rsa", "gmp")
    lancer("test_fichiers_blocs", "fichiers_blocs")
    lancer("test_blocs_io", "blocs_io")
    verifier_reference(BUILD / "tests" / "fichiers_blocs")
    bilan_python("Verification Python - fichiers par blocs", 1)
    lancer("test_phase2_loann", "phase2_loann")
    print("\n=== Phase 3 ===", flush=True)
    lancer("test_commandes_nada", "phase3")
    lancer("test_contacts", "phase3_adam")
    lancer("test_contacts_memoire", "phase3_adam")
    lancer("rejouer_contacts", "phase3_adam", ROOT / "phase3_adam/tests/scenario_contacts.txt")
    verifier_contacts(BUILD / "tests/phase3_adam/contacts_reference.bin")
    bilan_python("Verification Python - section des contacts", 1)
    lancer("test_interprete", "interprete")
    rejouer_scenario()
    print("\n=== Phase 4 ===", flush=True)
    lancer("test_digest", "phase4")
    verifier_digest(BUILD / "tests" / "phase4")
    lancer("test_signatures", "phase4_adam")
    print("\n=== Phase 5 ===", flush=True)
    lancer("test_phase5_adam", "phase5_adam")
    lancer("test_blockchain", "phase5")
    verifier_registre(BUILD / "tests" / "phase5" / "registre_reference.txt")
    print("\n=== Integration ===", flush=True)
    lancer("test_integration", "integration")
    rejouer_demo()
    recapitulatif()
    if any(echecs for _, _, echecs in BILANS):
        raise RuntimeError("Des controles ont echoue (voir le recapitulatif).")


def etude_maxprime():
    sortie = BUILD / "resultats_maxprime.txt"
    with sortie.open("w", encoding="utf-8", newline="\n") as fichier:
        fichier.write("Graine 20261015, 2000 paires par borne\n")
        for borne in (1000, 10000, 30000, 60000, 65536, 70000, 80000,
                      100000, 200000, 1000000, 5000000):
            resultat = lancer("test_maxprime", "maxprime", borne, 2000, 20261015,
                              stdout=subprocess.PIPE)
            texte = resultat.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
            fichier.write(texte)
            print(texte, end="", flush=True)
    print("\nResultats : " + str(sortie), flush=True)


def nettoyer():
    # On refuse de suivre un lien qui ferait sortir du dossier du projet.
    if BUILD.is_symlink() or BUILD.resolve() != ROOT / "build":
        raise RuntimeError("Le dossier build pointe ailleurs ; nettoyage refuse.")
    if BUILD.exists():
        shutil.rmtree(BUILD)
    print("Dossier build nettoye.")


def main():
    configurer_affichage_utf8()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="test",
                        choices=("all", "test", "test-reference", "test-maxprime", "clean"))
    action = parser.parse_args().action
    if action == "clean":
        nettoyer()
        return
    outils_locaux()
    noms = {"test-reference": ["test_base64"], "test-maxprime": ["test_maxprime"]}
    compiler(noms.get(action, PROGRAMMES))
    if action == "test":
        tester()
    elif action == "test-reference":
        reference_base64()
    elif action == "test-maxprime":
        etude_maxprime()


if __name__ == "__main__":
    if sys.version_info < (3, 9):
        sys.exit("Python 3.9 minimum est necessaire.")
    try:
        main()
    except subprocess.CalledProcessError as erreur:
        print("\nEchec de la commande : " + str(erreur.cmd), file=sys.stderr)
        sys.exit(erreur.returncode if erreur.returncode > 0 else 1)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as erreur:
        print("\nErreur : " + str(erreur), file=sys.stderr)
        sys.exit(1)
