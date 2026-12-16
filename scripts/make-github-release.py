"""
Pregătește dosarul github-release/NetGuard: o copie curată a proiectului, gata de publicat manual pe GitHub
(git init + git add + git push, sau „Upload files” din interfața GitHub).

Ce NU intră în copie (secrete, date locale, fișiere generate):
  • extension-key/ (cheia privată a extensiei), src/NetGuard.Server/keys/ (CA, cheia de semnare a politicilor)
  • baze de date (*.db), .env, appsettings.*.local.json
  • bin/, obj/, node_modules/, publish/, wwwroot/ generat, cache-urile serverului (geoip/, categories/, threatintel/)
  • extensia semnată (dashboard/public/ext/netguard.crx – fiecare o semnează cu cheia proprie)

La final verifică automat că în copie nu au rămas fișiere sau texte sensibile.
Utilizare: python scripts/make-github-release.py
"""
import os, re, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "github-release", "NetGuard")

# Ce se copiază (relativ la rădăcina proiectului)
INCLUDE = [
    "README.md", "LICENSE", "SECURITY.md", "NetGuard.sln", "Dockerfile", "docker-compose.yml", ".env.example", ".dockerignore",
    ".gitignore", ".gitattributes", "setup.sh", "setup.ps1",
    "docs", ".github", "src/NetGuard.Shared", "src/NetGuard.Server", "src/NetGuard.Agent", "dashboard", "extension",
    "installer/NetGuard.Agent.Installer", "scripts",
]
# Dosare excluse oriunde apar
SKIP_DIRS = {"bin", "obj", "node_modules", ".vs", ".git", "publish", "TestResults"}
# Căi excluse (relative, cu /)
SKIP_PATHS = {
    "src/NetGuard.Server/wwwroot", "src/NetGuard.Server/keys", "src/NetGuard.Server/geoip",
    "src/NetGuard.Server/categories", "src/NetGuard.Server/threatintel", "dashboard/public/ext",
    "extension-key", "github-release",
}
SKIP_FILES = re.compile(r"(\.db(-shm|-wal)?|\.pem|\.pfx|\.key|\.user|\.log|\.tsbuildinfo|^\.env)$|^\.env$", re.I)

# Texte care nu trebuie să apară în copie. Lista de bază e generică; datele personale și ale organizației (nume,
# domenii, e-mailuri) se scriu în fișierul local .release-private.txt (câte unul pe rând), care NU se publică.
# Se adaugă automat: calea dosarului personal, numele utilizatorului Windows și e-mailul din git config.
PRIVATE_LIST = os.path.join(ROOT, ".release-private.txt")


def forbidden_patterns() -> list[str]:
    pats = [r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY", re.escape(ROOT)]
    words = [os.path.expanduser("~"), os.environ.get("USERNAME") or os.environ.get("USER") or ""]
    try:
        email = subprocess.run(["git", "config", "--global", "user.email"], capture_output=True, text=True).stdout.strip()
        if email:
            words += [email, email.split("@")[0]]
    except OSError:
        pass
    if os.path.exists(PRIVATE_LIST):
        words += [w.strip() for w in open(PRIVATE_LIST, encoding="utf-8") if w.strip() and not w.startswith("#")]
    for w in words:
        if len(w) >= 3:
            # numele scurte (ex. utilizatorul Windows) doar ca „cuvânt întreg”, ca să nu prindă fragmente din cod
            pats.append(rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])" if len(w) < 8 else re.escape(w))
    return pats


def skipped(rel: str, name: str, is_dir: bool) -> bool:
    if is_dir and name in SKIP_DIRS:
        return True
    if any(rel == p or rel.startswith(p + "/") for p in SKIP_PATHS):
        return True
    return not is_dir and bool(SKIP_FILES.search(name)) and name != ".env.example"


def copy_tree(src_rel: str):
    src = os.path.join(ROOT, src_rel)
    if os.path.isfile(src):
        dst = os.path.join(OUT, src_rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
        return
    for base, dirs, files in os.walk(src):
        rel_base = os.path.relpath(base, ROOT).replace("\\", "/")
        dirs[:] = [d for d in dirs if not skipped(f"{rel_base}/{d}", d, True)]
        for f in files:
            rel = f"{rel_base}/{f}"
            if skipped(rel, f, False):
                continue
            dst = os.path.join(OUT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(os.path.join(base, f), dst)


def audit() -> list[str]:
    problems = []
    pat = re.compile("|".join(forbidden_patterns()), re.I)
    for base, dirs, files in os.walk(OUT):
        dirs[:] = [d for d in dirs if d != ".git"]
        for f in files:
            p = os.path.join(base, f)
            rel = os.path.relpath(p, OUT)
            if SKIP_FILES.search(f) and f != ".env.example":
                problems.append(f"fișier sensibil: {rel}")
                continue
            try:
                text = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            m = pat.search(text)
            if m:
                problems.append(f"{rel}: conține „{m.group(0)}”")
    return problems


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    # Conținutul vechi se șterge, dar depozitul git (.git) rămâne neatins: dosarul poate fi deja legat de GitHub
    os.makedirs(OUT, exist_ok=True)
    for name in os.listdir(OUT):
        if name == ".git":
            continue
        p = os.path.join(OUT, name)
        if os.path.isdir(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    for item in INCLUDE:
        if os.path.exists(os.path.join(ROOT, item)):
            copy_tree(item)
        else:
            print(f"lipsește (sărit): {item}")
    # Scripturile shell trebuie să aibă terminații de linie Unix
    for f in ("setup.sh",):
        p = os.path.join(OUT, f)
        if os.path.exists(p):
            data = open(p, "rb").read().replace(b"\r\n", b"\n")
            open(p, "wb").write(data)
    problems = audit()
    tree = [(b, fs) for b, _, fs in os.walk(OUT) if ".git" not in os.path.relpath(b, OUT).split(os.sep)]
    count = sum(len(fs) for _, fs in tree)
    size = sum(os.path.getsize(os.path.join(b, f)) for b, fs in tree for f in fs)
    print(f"Copie creată: {OUT}  ({count} fișiere, {size / 1024 / 1024:.1f} MB)")
    if problems:
        print("ATENȚIE – de verificat înainte de publicare:")
        for p in problems:
            print("  •", p)
        sys.exit(1)
    print("Verificare: nicio cheie privată, bază de date, .env sau cale locală în copie.")


if __name__ == "__main__":
    main()
