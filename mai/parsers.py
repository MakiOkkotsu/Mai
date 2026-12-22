# Turns typed input and dependency files into a list of "name version" strings to scan.
# Each parser returns unique entries in file order; versions are kept only when they're exact.

import json
import re
import tomllib
import xml.etree.ElementTree as ET


def _clean_version(spec) -> str:
    if not isinstance(spec, str):
        return ""
    parts = re.sub(r"^[\s^~>=<!v]+", "", spec).split(",")[0].split()
    version = parts[0] if parts else ""
    return version if re.match(r"^\d[\w.+\-]*$", version) else ""


def _add(items: list[str], name, version="") -> None:
    if not isinstance(name, str):
        return
    name = name.strip()
    if not name or not re.match(r"^[\w.@/\-+ ]+$", name):
        return
    version = _clean_version(version)
    entry = f"{name} {version}" if version else name
    if entry not in items:
        items.append(entry)


# One component per line. Separators like ==, @ or : become spaces; # lines are skipped.
def parse_manual_text(raw: str) -> list[str]:
    items: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        cleaned = re.sub(r"\s*(==|>=|<=|~=|!=|[@:/])\s*", " ", line)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if cleaned and cleaned not in items:
            items.append(cleaned)
    return items


# --- Python ---

def parse_requirements_txt(content: str) -> list[str]:
    items: list[str] = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[.*?\])?\s*(?:==|>=|<=|~=|!=)?\s*([0-9A-Za-z_.\-]+)?", line)
        if m:
            entry = f"{m.group(1)} {m.group(2)}" if m.group(2) else m.group(1)
            if entry not in items:
                items.append(entry)
    return items


# PEP 508 strings like "django[argon2]>=4.2,<5 ; python_version > '3.8'".
def _add_pep508(items: list[str], requirement) -> None:
    if not isinstance(requirement, str):
        return
    requirement = requirement.split(";", 1)[0]
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)", requirement)
    if not m:
        return
    pinned = re.search(r"(?:===?|~=|>=)\s*([0-9][^,;\s)]*)", requirement[m.end():])
    _add(items, m.group(1), pinned.group(1) if pinned else "")


def _add_dep_table(items: list[str], table, skip=("python",)) -> None:
    if not isinstance(table, dict):
        return
    for name, spec in table.items():
        if name.lower() in skip:
            continue
        if isinstance(spec, dict):
            _add(items, spec.get("package", name), spec.get("version", ""))
        else:
            _add(items, name, spec)


# Covers PEP 621 ([project]), dependency groups and Poetry's [tool.poetry] tables.
def parse_pyproject_toml(content: str) -> list[str]:
    data = tomllib.loads(content)
    items: list[str] = []
    project = data.get("project", {})
    for req in project.get("dependencies", []):
        _add_pep508(items, req)
    for group in project.get("optional-dependencies", {}).values():
        for req in group:
            _add_pep508(items, req)
    for group in data.get("dependency-groups", {}).values():
        for req in group:
            _add_pep508(items, req)
    poetry = data.get("tool", {}).get("poetry", {})
    _add_dep_table(items, poetry.get("dependencies"))
    _add_dep_table(items, poetry.get("dev-dependencies"))
    for group in poetry.get("group", {}).values():
        _add_dep_table(items, group.get("dependencies"))
    return items


def parse_pipfile(content: str) -> list[str]:
    data = tomllib.loads(content)
    items: list[str] = []
    _add_dep_table(items, data.get("packages"))
    _add_dep_table(items, data.get("dev-packages"))
    return items


def parse_pipfile_lock(content: str) -> list[str]:
    data = json.loads(content)
    items: list[str] = []
    for section in ("default", "develop"):
        for name, info in data.get(section, {}).items():
            _add(items, name, info.get("version", "") if isinstance(info, dict) else "")
    return items


# poetry.lock, uv.lock and Cargo.lock all list resolved packages as [[package]] tables.
def parse_toml_lock(content: str) -> list[str]:
    data = tomllib.loads(content)
    items: list[str] = []
    for package in data.get("package", []):
        if isinstance(package, dict):
            _add(items, package.get("name"), package.get("version", ""))
    return items


# --- JavaScript ---

# Merges dependencies and devDependencies. Scoped names keep only the package part (@org/pkg -> pkg).
def parse_package_json(content: str) -> list[str]:
    data = json.loads(content)
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    items: list[str] = []
    for pkg, ver in deps.items():
        clean_pkg = pkg.split("/")[-1]
        clean_ver = re.sub(r"^[\^~>=<\s]+", "", str(ver)).split(" ")[0]
        entry = f"{clean_pkg} {clean_ver}" if re.match(r"^\d", clean_ver) else clean_pkg
        if entry not in items:
            items.append(entry)
    return items


# Only the project's direct dependencies, with the exact versions that were installed.
def parse_package_lock(content: str) -> list[str]:
    data = json.loads(content)
    items: list[str] = []
    packages = data.get("packages")
    if isinstance(packages, dict) and "" in packages:
        root = packages[""]
        names = {**root.get("dependencies", {}), **root.get("devDependencies", {})}
        for name in names:
            installed = packages.get(f"node_modules/{name}", {})
            _add(items, name.split("/")[-1], installed.get("version", ""))
        return items
    for name, info in data.get("dependencies", {}).items():
        _add(items, name.split("/")[-1], info.get("version", "") if isinstance(info, dict) else "")
    return items


# --- PHP ---

# "vendor/package" becomes "vendor package" so NVD can match both words ("monolog/monolog" -> "monolog").
def _composer_name(name: str) -> str:
    vendor, _, package = name.partition("/")
    return vendor if vendor == package else f"{vendor} {package}"


def parse_composer_json(content: str) -> list[str]:
    data = json.loads(content)
    items: list[str] = []
    for section in ("require", "require-dev"):
        for name, spec in data.get(section, {}).items():
            if name == "php" or name.startswith(("ext-", "lib-", "composer-")) or "/" not in name:
                continue
            _add(items, _composer_name(name), spec)
    return items


def parse_composer_lock(content: str) -> list[str]:
    data = json.loads(content)
    items: list[str] = []
    for section in ("packages", "packages-dev"):
        for package in data.get(section, []):
            if isinstance(package, dict) and isinstance(package.get("name"), str):
                _add(items, _composer_name(package["name"]), package.get("version", ""))
    return items


# --- Ruby ---

def parse_gemfile(content: str) -> list[str]:
    items: list[str] = []
    for line in content.splitlines():
        m = re.match(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", line)
        if m:
            _add(items, m.group(1), m.group(2) or "")
    return items


# Gems sit 4 spaces deep under "specs:"; deeper lines are their own dependencies.
def parse_gemfile_lock(content: str) -> list[str]:
    items: list[str] = []
    for line in content.splitlines():
        m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line)
        if m:
            _add(items, m.group(1), m.group(2).split("-")[0])
    return items


# --- Rust ---

def parse_cargo_toml(content: str) -> list[str]:
    data = tomllib.loads(content)
    items: list[str] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        _add_dep_table(items, data.get(section), skip=())
    _add_dep_table(items, data.get("workspace", {}).get("dependencies"), skip=())
    return items


# --- Java ---

def _parse_xml(content: str) -> ET.Element:
    # Dependency files never need DTDs, and refusing them blocks entity-expansion attacks.
    if re.search(r"<!(DOCTYPE|ENTITY)", content, re.I):
        raise ValueError("XML files with DOCTYPE or ENTITY declarations aren't supported.")
    root = ET.fromstring(content)
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


# Uses the artifactId as the name. ${property} versions are resolved from <properties>.
def parse_pom_xml(content: str) -> list[str]:
    root = _parse_xml(content)
    props = {el.tag: (el.text or "").strip() for el in root.findall("./properties/*")}
    project_version = (root.findtext("version") or root.findtext("parent/version") or "").strip()
    props.setdefault("project.version", project_version)
    items: list[str] = []
    for dep in root.iter("dependency"):
        artifact = (dep.findtext("artifactId") or "").strip()
        version = (dep.findtext("version") or "").strip()
        m = re.fullmatch(r"\$\{([^}]+)\}", version)
        if m:
            version = props.get(m.group(1), "")
        _add(items, artifact, version)
    return items


# Picks up "group:artifact:version" strings in build.gradle and build.gradle.kts.
def parse_gradle(content: str) -> list[str]:
    items: list[str] = []
    for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([0-9][\w.\-+]*)['"]""", content):
        _add(items, m.group(2), m.group(3))
    return items


# --- .NET ---

def parse_csproj(content: str) -> list[str]:
    root = _parse_xml(content)
    items: list[str] = []
    for ref in list(root.iter("PackageReference")) + list(root.iter("PackageVersion")):
        name = ref.get("Include") or ref.get("Update")
        version = ref.get("Version") or (ref.findtext("Version") or "").strip()
        _add(items, name, version)
    return items


def parse_packages_config(content: str) -> list[str]:
    root = _parse_xml(content)
    items: list[str] = []
    for package in root.iter("package"):
        _add(items, package.get("id"), package.get("version", ""))
    return items


# --- Go ---

def parse_go_mod(content: str) -> list[str]:
    items: list[str] = []
    for line in content.splitlines():
        m = re.match(r"^\s*([a-zA-Z0-9.\-_/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)", line)
        if m:
            entry = f"{m.group(1).split('/')[-1]} {m.group(2)}"
            if entry not in items:
                items.append(entry)
    return items


PARSERS_BY_NAME = {
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "pyproject.toml": parse_pyproject_toml,
    "pipfile": parse_pipfile,
    "pipfile.lock": parse_pipfile_lock,
    "poetry.lock": parse_toml_lock,
    "uv.lock": parse_toml_lock,
    "composer.json": parse_composer_json,
    "composer.lock": parse_composer_lock,
    "gemfile": parse_gemfile,
    "gems.rb": parse_gemfile,
    "gemfile.lock": parse_gemfile_lock,
    "gems.locked": parse_gemfile_lock,
    "cargo.toml": parse_cargo_toml,
    "cargo.lock": parse_toml_lock,
    "pom.xml": parse_pom_xml,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "packages.config": parse_packages_config,
    "directory.packages.props": parse_csproj,
    "go.mod": parse_go_mod,
}

PARSERS_BY_EXTENSION = {
    ".csproj": parse_csproj,
    ".fsproj": parse_csproj,
    ".vbproj": parse_csproj,
    ".gradle": parse_gradle,
    ".json": parse_package_json,
    ".txt": parse_requirements_txt,
}


# Picks a parser from the file name. Browser download suffixes like "package (1).json" are
# ignored, and anything unrecognised is read like manual input.
def parse_uploaded_file(filename: str, content: str) -> list[str]:
    lower = re.sub(r"\s*\(\d+\)(?=\.[^.]+$|$)", "", filename.lower().strip())
    if lower in PARSERS_BY_NAME:
        return PARSERS_BY_NAME[lower](content)
    for extension, parser in PARSERS_BY_EXTENSION.items():
        if lower.endswith(extension):
            return parser(content)
    return parse_manual_text(content)
