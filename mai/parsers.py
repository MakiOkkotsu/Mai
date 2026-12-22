"""Turns what the user types or uploads into a clean list of "name version" lookups.

Note to self: every parser here returns the same thing, a list of strings like
["flask 2.0.1", "requests 2.31.0"]. Each string later becomes one NVD keyword search.
Duplicates are skipped so the same package is never looked up twice.
"""

import json
import re


def parse_manual_text(raw: str) -> list[str]:
    """Manual box: one component per line, like "nginx 1.24.0" or "django==4.2.1"."""
    items: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        # Skip empty lines and lines starting with "#" (so I can leave notes in the box).
        if not line or line.startswith("#"):
            continue
        # Swap version symbols (==, >=, <=, ~=, !=) and @ : / for a space, so
        # "django==4.2.1" becomes "django 4.2.1". NVD's search works best with plain words.
        cleaned = re.sub(r"\s*(==|>=|<=|~=|!=|[@:/])\s*", " ", line)
        # Squash any run of spaces down to one.
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if cleaned and cleaned not in items:
            items.append(cleaned)
    return items


def parse_requirements_txt(content: str) -> list[str]:
    """Python requirements.txt: lines like "requests==2.31.0" or "flask[async]>=2.0"."""
    items: list[str] = []
    for line in content.splitlines():
        # Drop anything after "#" (comments), then trim spaces.
        line = line.split("#", 1)[0].strip()
        # Skip options (-r other.txt, -e .) and direct links (git+..., http...): they aren't
        # simple package names NVD can search for.
        if not line or line.startswith(("-", "git+", "http")):
            continue
        # The pattern grabs: (1) the package name, skips optional [extras] and the comparison
        # symbol, then (2) the version number if there is one.
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[.*?\])?\s*(?:==|>=|<=|~=|!=)?\s*([0-9A-Za-z_.\-]+)?", line)
        if m:
            entry = f"{m.group(1)} {m.group(2)}" if m.group(2) else m.group(1)
            if entry not in items:
                items.append(entry)
    return items


def parse_package_json(content: str) -> list[str]:
    """Node package.json: reads both "dependencies" and "devDependencies"."""
    data = json.loads(content)
    # Merge both sections into one dictionary of {package name: version range}.
    # To also read other sections (like "peerDependencies"), add them here.
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    items: list[str] = []
    for pkg, ver in deps.items():
        # Scoped packages look like "@angular/core"; NVD knows them as "core", so keep the last part.
        clean_pkg = pkg.split("/")[-1]
        # Strip range symbols like ^ ~ >= so "^4.18.2" becomes "4.18.2".
        clean_ver = re.sub(r"^[\^~>=<\s]+", "", str(ver)).split(" ")[0]
        # Only keep the version if it starts with a digit (skips things like "latest" or a git URL).
        entry = f"{clean_pkg} {clean_ver}" if re.match(r"^\d", clean_ver) else clean_pkg
        if entry not in items:
            items.append(entry)
    return items


def parse_go_mod(content: str) -> list[str]:
    """Go go.mod: lines like "github.com/gin-gonic/gin v1.9.1"."""
    items: list[str] = []
    for line in content.splitlines():
        # Match "module/path vX.Y.Z" anywhere a module is listed (single line or inside a block).
        m = re.match(r"^\s*([a-zA-Z0-9.\-_/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)", line)
        if m:
            # Keep only the last part of the path ("gin") plus the version without the "v".
            entry = f"{m.group(1).split('/')[-1]} {m.group(2)}"
            if entry not in items:
                items.append(entry)
    return items


def parse_uploaded_file(filename: str, content: str) -> list[str]:
    """Pick the right parser based on the uploaded file's name.

    To support a new file type: write a parse_... function above, then add a check here.
    Anything unrecognised is treated like the manual text box.
    """
    lower = filename.lower()
    if lower.endswith(".json"):
        return parse_package_json(content)
    if lower.endswith("go.mod"):
        return parse_go_mod(content)
    if lower.endswith(".txt"):
        return parse_requirements_txt(content)
    return parse_manual_text(content)
