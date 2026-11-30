"""Every paper code (P03, P05, ...) used in the repository is explained in docs/glossary.md."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE_RE = re.compile(r"\bP\d{2}\b")
SCANNED = ["README.md", "config", "data/README.md", "docs/decisions.md", "scripts", "src", "tests"]
SUFFIXES = {".md", ".py", ".yaml", ".txt"}


def _files():
    for entry in SCANNED:
        path = ROOT / entry
        if path.is_file():
            yield path
        elif path.is_dir():
            yield from (p for p in sorted(path.rglob("*"))
                        if p.is_file() and p.suffix in SUFFIXES and "__pycache__" not in p.parts)


def test_every_paper_code_is_in_the_glossary():
    glossary = (ROOT / "docs" / "glossary.md").read_text(encoding="utf-8")
    explained = set(re.findall(r"^\| (P\d{2}) \|", glossary, flags=re.MULTILINE))
    used = {}
    for path in _files():
        if path.name == "test_glossary.py":
            continue
        for code in CODE_RE.findall(path.read_text(encoding="utf-8")):
            used.setdefault(code, path.relative_to(ROOT).as_posix())
    missing = {code: where for code, where in used.items() if code not in explained}
    assert not missing, f"paper codes used but not in docs/glossary.md: {missing}"
