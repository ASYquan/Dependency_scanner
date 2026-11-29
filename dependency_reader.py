"""Read pip and npm dependencies from a single source code repository.

Looks for requirements.txt and package.json in the top level of the
repository and returns one record per dependency. If package-lock.json
is present next to package.json, the indirect npm dependencies are
read from it as well.

Each record is a dict of strings with the keys name, version, type,
scope, relationship, path, purl and repository. sbom.py adds commit.

Routine Listings
----------------
find_dependency_files
    List the dependency files in a repository.
read_repo
    Read all dependencies of a repository.
parse_requirements
    Parse a requirements.txt file.
parse_package_json
    Parse a package.json file.
parse_package_lock
    Read the indirect dependencies from a package-lock.json file.
"""

import json
import os
import re

REQUIREMENTS_FILE = "requirements.txt"
PACKAGE_JSON_FILE = "package.json"
PACKAGE_LOCK_FILE = "package-lock.json"

# Each package.json section and the scope written to the SBOM for it.
NPM_SECTIONS = {
    "dependencies": "runtime",
    "devDependencies": "dev",
    "optionalDependencies": "optional",
    "peerDependencies": "peer",
}

VERSION_OPERATOR_CHARS = "=<>!~("


class DependencyFileError(Exception):
    """A dependency file exists but could not be read or parsed."""


def find_dependency_files(repo_path: str) -> list:
    """Return the dependency files in the top level of a repository.

    Only regular files (or links to them) count, so a named pipe can't
    make the reader hang.

    Parameters
    ----------
    repo_path : str
        Path of the repository.

    Returns
    -------
    list of str
        Absolute paths, in the order requirements.txt, package.json,
        package-lock.json. The lock file is only included when
        package.json is there too.

    Raises
    ------
    NotADirectoryError
        If `repo_path` isn't a directory.
    """
    repo_path = os.path.abspath(repo_path)
    if not os.path.isdir(repo_path):
        raise NotADirectoryError(f"'{repo_path}' is not a directory")

    found = []
    requirements = os.path.join(repo_path, REQUIREMENTS_FILE)
    package_json = os.path.join(repo_path, PACKAGE_JSON_FILE)
    package_lock = os.path.join(repo_path, PACKAGE_LOCK_FILE)
    if os.path.isfile(requirements):
        found.append(requirements)
    if os.path.isfile(package_json):
        found.append(package_json)
        if os.path.isfile(package_lock):
            found.append(package_lock)
    return found


def read_repo(repo_path: str) -> list:
    """Return all dependencies found in a repository.

    Parameters
    ----------
    repo_path : str
        Path of the repository.

    Returns
    -------
    list of dict
        One record per dependency in the files `find_dependency_files`
        returns, tagged with the repository's directory name.

    Raises
    ------
    DependencyFileError
        If a dependency file can't be read or parsed.
    NotADirectoryError
        If `repo_path` isn't a directory.
    """
    repo_path = os.path.abspath(repo_path)
    repository = os.path.basename(repo_path.rstrip(os.sep))

    dependencies = []
    direct_npm = set()
    # find_dependency_files returns package.json before
    # package-lock.json, so direct_npm is filled before the lock file
    # is read.
    for path in find_dependency_files(repo_path):
        filename = os.path.basename(path)
        if filename == REQUIREMENTS_FILE:
            dependencies += parse_requirements(path)
        elif filename == PACKAGE_JSON_FILE:
            npm = parse_package_json(path)
            for dep in npm:
                direct_npm.add(dep["name"])
            dependencies += npm
        else:
            dependencies += parse_package_lock(path, direct_npm)

    for dep in dependencies:
        dep["repository"] = repository
    return dependencies


# --- requirements.txt -------------------------------------------------


def parse_requirements(path: str) -> list:
    """Return the dependencies listed in a pip requirements.txt file.

    Options, URLs and local paths without a package name are skipped,
    and extras and environment markers are removed.

    Parameters
    ----------
    path : str
        Path of the requirements.txt file.

    Returns
    -------
    list of dict
        One record per requirement. The version is the exact version
        for a single ``==`` pin, otherwise the specifier without
        spaces.

    Raises
    ------
    DependencyFileError
        If the file can't be read or isn't valid UTF-8.
    """
    path = os.path.abspath(path)
    text = _read_text(path)

    dependencies = []
    for line in _join_continued_lines(text):
        parsed = _parse_requirement_line(line)
        if parsed is None:
            continue
        name, spec = parsed
        dependencies.append(
            {
                "name": name,
                "version": _pip_version(spec),
                "type": "pip",
                "scope": "runtime",
                "relationship": "direct",
                "path": path,
                "purl": _pypi_purl(name, spec),
            }
        )
    return dependencies


def _join_continued_lines(text: str) -> list:
    """Return the lines of text, joining lines ending in a backslash."""
    lines = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        lines.append(pending + raw)
        pending = ""
    if pending:
        lines.append(pending)
    return lines


def _strip_comment(line: str) -> str:
    """Remove a trailing '# comment' from a requirements line."""
    # pip only treats '#' as a comment at the start of a line or after
    # whitespace, so URL fragments like '#egg=name' are left alone.
    for i in range(len(line)):
        if line[i] == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def _parse_requirement_line(line: str) -> tuple | None:
    """Split a requirement line into its name and version specifier.

    Returns
    -------
    tuple of (str, str) or None
        ``(name, version_spec)``, or None for lines to skip: blank
        lines, comments, options, URLs and local paths.
    """
    line = _strip_comment(line).strip()

    # Options such as -r, -e, -c, --index-url are not dependencies.
    if line == "" or line.startswith("-"):
        return None

    # Cut off per-requirement options, e.g. 'pkg==1.0 --hash=...'. The
    # pattern is whitespace followed by '--'.
    option = re.search(r"\s--", line)
    if option:
        line = line[: option.start()]

    # Drop environment markers, e.g. 'pywin32; sys_platform == "win32"'.
    line = line.split(";")[0].strip()

    # The name is everything up to the first character that can't be
    # part of a package name.
    end = 0
    while end < len(line) and (line[end].isalnum() or line[end] in "._-"):
        end += 1
    name = line[:end]
    rest = line[end:].strip()

    if name == "" or not name[0].isalnum():
        return None
    # Skip URLs, VCS links and paths (git+https://..., ./pkg, C:\pkg).
    if rest and rest[0] not in "[@" + VERSION_OPERATOR_CHARS:
        return None
    # Skip local archives such as 'pkg-1.0-py3-none-any.whl'.
    for ending in (".whl", ".zip", ".tar.gz", ".tgz"):
        if name.endswith(ending):
            return None

    # Drop extras, e.g. 'requests[socks]'.
    if rest.startswith("["):
        close = rest.find("]")
        if close == -1:
            return None
        rest = rest[close + 1 :].strip()
    # 'pkg @ https://...' gives the URL as the version.
    if rest.startswith("@"):
        return name, rest[1:].strip()

    # Remove all whitespace, so '>= 2.0' becomes '>=2.0'.
    spec = "".join(rest.split())
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1]
    return name, spec


def _pinned_pip_version(spec: str) -> str | None:
    """Return the version of a single '==X' pin, otherwise None."""
    if not spec.startswith("==") or spec.startswith("==="):
        return None
    version = spec[2:]
    if version == "" or "," in version or "*" in version:
        return None
    return version


def _pip_version(spec: str) -> str:
    """Return the pinned version, or the spec if it isn't a pin."""
    pinned = _pinned_pip_version(spec)
    if pinned is None:
        return spec
    return pinned


def _pypi_purl(name: str, spec: str) -> str:
    """Return the purl of a PyPI package, with the version if pinned."""
    # PEP 503 normalisation: lowercase, and runs of '-', '_' and '.'
    # become a single '-'.
    normalized = ""
    for char in name.lower():
        if char in "-_.":
            if normalized == "" or normalized[-1] != "-":
                normalized += "-"
        else:
            normalized += char
    purl = "pkg:pypi/" + _purl_encode(normalized)

    pinned = _pinned_pip_version(spec)
    if pinned is not None:
        purl += "@" + _purl_encode(pinned)
    return purl


# --- package.json -----------------------------------------------------


def parse_package_json(path: str) -> list:
    """Return the dependencies listed in an npm package.json file.

    Parameters
    ----------
    path : str
        Path of the package.json file.

    Returns
    -------
    list of dict
        One record per entry in the sections in `NPM_SECTIONS`, so a
        package listed in two sections gives two records with
        different scopes.

    Raises
    ------
    DependencyFileError
        If the file can't be read or doesn't contain a JSON object.
    """
    path = os.path.abspath(path)
    data = _read_json_object(path)

    dependencies = []
    for section, scope in NPM_SECTIONS.items():
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            # npm versions are strings. Anything else is written as
            # JSON, the way it appears in the file.
            if not isinstance(spec, str):
                spec = json.dumps(spec)
            dependencies.append(
                {
                    "name": name,
                    "version": spec,
                    "type": "npm",
                    "scope": scope,
                    "relationship": "direct",
                    "path": path,
                    "purl": _npm_purl(name, spec),
                }
            )
    return dependencies


def parse_package_lock(path: str, direct: set) -> list:
    """Return the indirect dependencies recorded in a package-lock.json.

    Lock file versions 1, 2 and 3 are supported.

    Parameters
    ----------
    path : str
        Path of the package-lock.json file.
    direct : set of str
        Package names from package.json. These are skipped at the top
        level because package.json already lists them; copies
        installed deeper in the tree are indirect and included.

    Returns
    -------
    list of dict
        One record per installed package and version. Identical
        entries are listed once.

    Raises
    ------
    DependencyFileError
        If the file can't be read or doesn't contain a JSON object.
    """
    path = os.path.abspath(path)
    data = _read_json_object(path)

    dependencies = []
    seen = set()
    for name, info, top_level in _lock_entries(data):
        if top_level and name in direct:
            continue
        version = info.get("version")
        if not isinstance(version, str):
            version = ""
        scope = _lock_scope(info)
        if (name, version, scope) in seen:
            continue
        seen.add((name, version, scope))
        dependencies.append(
            {
                "name": name,
                "version": version,
                "type": "npm",
                "scope": scope,
                "relationship": "indirect",
                "path": path,
                "purl": _npm_purl(name, version),
            }
        )
    return dependencies


def _lock_entries(data: dict) -> list:
    """Return every package in a lock file.

    Returns
    -------
    list of tuple
        ``(name, entry, top_level)`` for each package, where `entry`
        is its dict in the lock file and `top_level` is True for
        packages installed directly in the project's node_modules.
    """
    packages = data.get("packages")
    if isinstance(packages, dict):
        return _lock_entries_flat(packages)
    if isinstance(data.get("dependencies"), dict):
        return _lock_entries_nested(data["dependencies"])
    return []


def _lock_entries_flat(packages: dict) -> list:
    """Read lockfileVersion 2 and 3, a flat map of install locations.

    Locations look like 'node_modules/a/node_modules/b'; "" is the
    project itself. Links to local folders are skipped.
    """
    entries = []
    for location, info in packages.items():
        if "node_modules/" not in location or not isinstance(info, dict):
            continue
        if info.get("link"):  # A local folder, not an installed package.
            continue
        # The name is what comes after the last 'node_modules/'.
        name = location.split("node_modules/")[-1]
        top_level = location == "node_modules/" + name
        entries.append((name, info, top_level))
    return entries


def _lock_entries_nested(tree: dict) -> list:
    """Read lockfileVersion 1 (npm 6 and older), a nested tree.

    Walked with a list of levels still to visit instead of recursion,
    so a deeply nested file can't crash it.
    """
    entries = []
    pending = [(tree, True)]
    while len(pending) > 0:
        level, top_level = pending.pop(0)
        for name, info in level.items():
            if not isinstance(info, dict):
                continue
            entries.append((name, info, top_level))
            nested = info.get("dependencies")
            if isinstance(nested, dict):
                pending.append((nested, False))
    return entries


def _lock_scope(info: dict) -> str:
    """Return a lock entry's scope from its dev/optional/peer flags."""
    if info.get("dev") or info.get("devOptional"):
        return "dev"
    if info.get("optional"):
        return "optional"
    if info.get("peer"):
        return "peer"
    return "runtime"


def _exact_npm_version(spec: str) -> str | None:
    """Return spec if it is an exact x.y.z version, otherwise None.

    Surrounding spaces and a leading '=' or 'v' are removed.
    """
    version = spec.strip().lstrip("=v")
    # Ignore build metadata ('+...') and pre-release ('-...') parts.
    core = version.split("+")[0].split("-")[0]
    parts = core.split(".")
    if len(parts) != 3:
        return None
    for part in parts:
        # isdigit() alone also accepts characters like '²'.
        if not part.isascii() or not part.isdigit():
            return None
    return version


def _npm_purl(name: str, spec: str) -> str:
    """Return the purl of an npm package, with the version if exact."""
    if name.startswith("@") and "/" in name:
        scope, package = name[1:].split("/", 1)
        purl = "pkg:npm/%40" + _purl_encode(scope) + "/" + _purl_encode(package)
    else:
        purl = "pkg:npm/" + _purl_encode(name)

    exact = _exact_npm_version(spec)
    if exact is not None:
        purl += "@" + _purl_encode(exact)
    return purl


# --- helpers ----------------------------------------------------------


def _read_json_object(path: str) -> dict:
    """Return the JSON object in a file.

    Raises
    ------
    DependencyFileError
        If the file can't be read, isn't valid JSON, or holds
        something other than an object.
    """
    text = _read_text(path)
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as e:
        # RecursionError means it's nested too deeply, e.g. '[[[[...'.
        raise DependencyFileError(f"'{path}' is not valid JSON: {e}")
    if not isinstance(data, dict):
        raise DependencyFileError(f"'{path}' does not contain a JSON object")
    return data


def _read_text(path: str) -> str:
    """Return a UTF-8 text file's contents, without a byte order mark.

    Raises
    ------
    DependencyFileError
        If the file can't be read or isn't valid UTF-8.
    """
    # utf-8-sig also reads files that start with a byte order mark,
    # which some Windows editors add.
    try:
        with open(path, encoding="utf-8-sig") as f:
            return f.read()
    except UnicodeDecodeError:
        raise DependencyFileError(f"'{path}' is not valid UTF-8 text")
    except OSError as e:
        raise DependencyFileError(f"could not read '{path}': {e.strerror}")


def _purl_encode(value: str) -> str:
    """Percent-encode value for use in a package URL."""
    safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~"
    encoded = ""
    for char in value:
        if char in safe:
            encoded += char
        else:
            # Each UTF-8 byte as '%' and two hex digits: '@' is '%40'.
            for byte in char.encode("utf-8"):
                encoded += f"%{byte:02X}"
    return encoded
