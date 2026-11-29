"""Generate a software bill of materials (SBOM) for git repositories.

Every immediate subdirectory of a directory that is a git repository
is scanned for requirements.txt and package.json. The result is written
to sbom.csv and sbom.json in that directory.

Usage::

    python3 sbom.py <directory>

Routine Listings
----------------
run
    Run the command line tool and return the exit code.
find_repos
    Find the git repositories in a directory.
scan
    Read the dependencies of those repositories.
git_commit
    Read the commit a repository's HEAD points to.
write_csv
    Write dependencies to a CSV file.
write_json
    Write dependencies and repository summaries to a JSON file.

See Also
--------
dependency_reader : Reads the dependency files of one repository. Its
    parsers are re-exported here.
"""

import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime, timezone

# Checked before importing dependency_reader, which fails on older
# versions because of its type hints.
if sys.version_info < (3, 10):
    sys.exit(
        f"Error: sbom.py requires Python 3.10 or newer, "
        f"this is Python {sys.version.split()[0]}"
    )

from dependency_reader import (  # noqa: E402
    PACKAGE_JSON_FILE,
    REQUIREMENTS_FILE,
    DependencyFileError,
    find_dependency_files,
    parse_package_json,
    parse_package_lock,
    parse_requirements,
    read_repo,
)

# Names that other scripts, and the tests, can import from sbom.
__all__ = [
    "DependencyFileError",
    "find_repos",
    "git_commit",
    "parse_package_json",
    "parse_package_lock",
    "parse_requirements",
    "run",
    "scan",
    "write_csv",
    "write_json",
]

CSV_FILE = "sbom.csv"
JSON_FILE = "sbom.json"
COLUMNS = (
    "name",
    "version",
    "type",
    "path",
    "scope",
    "relationship",
    "purl",
    "repository",
    "commit",
)

# Spreadsheet programs treat cells starting with these as formulas.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Scoped npm package names such as '@babel/core' start with '@', but npm
# only allows characters that can't form a formula call, so they are
# left as they are. The pattern is '@scope/name', where both parts use
# lowercase letters, digits and '-._~' and don't start with '.' or '_'.
SCOPED_NPM_NAME = re.compile(r"@[a-z0-9~-][a-z0-9._~-]*/[a-z0-9~-][a-z0-9._~-]*")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2


# --- repositories -----------------------------------------------------


def find_repos(root: str) -> list:
    """Return the git repositories directly inside a directory.

    A subdirectory counts as a repository if it contains ``.git``,
    either a directory or a file (worktrees and submodules).

    Parameters
    ----------
    root : str
        Directory to look in.

    Returns
    -------
    list of str
        Absolute paths of the repositories, sorted by name.

    Raises
    ------
    OSError
        If `root` can't be listed.
    """
    root = os.path.abspath(root)
    repos = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if os.path.isdir(path) and os.path.exists(os.path.join(path, ".git")):
            repos.append(path)
    return repos


def scan(root: str) -> list:
    """Return the dependencies of every repository inside a directory.

    Unlike the command line tool, broken repositories are not skipped.

    Parameters
    ----------
    root : str
        Directory containing the repositories.

    Returns
    -------
    list of dict
        One record per dependency, including its repository's commit.

    Raises
    ------
    OSError
        If `root` can't be listed.
    DependencyFileError
        If a dependency file can't be read or parsed.
    """
    dependencies = []
    for repo in find_repos(root):
        commit = git_commit(repo)
        for dep in read_repo(repo):
            dep["commit"] = commit
            dependencies.append(dep)
    return dependencies


# --- git commit -------------------------------------------------------


def git_commit(repo_path: str) -> str:
    """Return the commit hash HEAD points to.

    Reads the files in ``.git`` directly instead of running git:
    ``HEAD``, the ref files and ``packed-refs``. A ``.git`` file, as
    used by worktrees and submodules, is followed.

    Parameters
    ----------
    repo_path : str
        Path of the repository.

    Returns
    -------
    str
        The commit hash, or "" for repositories without commits, with
        a broken ``.git``, or using the reftable format.
    """
    git_dir = _git_dir(repo_path)
    if git_dir is None:
        return ""
    common_dir = _common_dir(git_dir)

    value = _read_first_line(os.path.join(git_dir, "HEAD"))
    # HEAD usually says 'ref: refs/heads/main', and that ref can point
    # to another ref. Follow them, with a limit in case of a loop.
    for _ in range(10):
        if value is None:
            return ""
        if not value.startswith("ref:"):
            if _is_hash(value):
                return value
            return ""
        value = _read_ref(git_dir, common_dir, value[4:].strip())
    return ""


def _git_dir(repo_path: str) -> str | None:
    """Return the git directory of a repository, or None if none."""
    dot_git = os.path.join(repo_path, ".git")
    if os.path.isdir(dot_git):
        return dot_git
    # Worktrees and submodules have a .git file with 'gitdir: <path>'.
    line = _read_first_line(dot_git)
    if line and line.startswith("gitdir:"):
        path = os.path.join(repo_path, line[7:].strip())
        if os.path.isdir(path):
            return os.path.normpath(path)
    return None


def _common_dir(git_dir: str) -> str:
    """Return the directory that holds the shared refs.

    This is `git_dir` itself, except in worktrees, where the commondir
    file points to the main repository's git directory.
    """
    line = _read_first_line(os.path.join(git_dir, "commondir"))
    if line:
        path = os.path.normpath(os.path.join(git_dir, line))
        if os.path.isdir(path):
            return path
    return git_dir


def _read_ref(git_dir: str, common_dir: str, ref: str) -> str | None:
    """Return what a ref like 'refs/heads/main' points to, or None.

    Refs starting with '/' or containing '..' are rejected, so a
    crafted HEAD can't make the tool read files outside the git
    directory.
    """
    if ref.startswith("/") or ".." in ref.split("/"):
        return None
    folders = [git_dir]
    if common_dir != git_dir:
        folders.append(common_dir)
    for folder in folders:
        value = _read_first_line(os.path.join(folder, ref))
        if value:
            return value
    return _packed_ref(common_dir, ref)


def _packed_ref(git_dir: str, ref: str) -> str | None:
    """Look up a ref in packed-refs, where git stores refs in bulk."""
    try:
        with open(os.path.join(git_dir, "packed-refs"), encoding="utf-8") as f:
            for line in f:
                if line.startswith("#") or line.startswith("^"):
                    continue
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
    except (OSError, UnicodeDecodeError):
        pass
    return None


def _read_first_line(path: str) -> str | None:
    """Return a file's first line, stripped, or None if unreadable."""
    try:
        with open(path, encoding="utf-8") as f:
            return f.readline().strip()
    except (OSError, UnicodeDecodeError):
        return None


def _is_hash(value: str) -> bool:
    """Return True if value looks like a SHA-1 or SHA-256 hash."""
    if len(value) != 40 and len(value) != 64:
        return False
    for char in value:
        if char not in "0123456789abcdefABCDEF":
            return False
    return True


# --- output -----------------------------------------------------------


def write_csv(dependencies: list, path: str) -> None:
    """Write the dependencies to a CSV file, one row per dependency.

    The columns are those in `COLUMNS`; missing fields are left empty.
    Values a spreadsheet would run as a formula get a ``'`` in front.

    Parameters
    ----------
    dependencies : list of dict
        The dependency records.
    path : str
        File to write. An existing file is overwritten.

    Raises
    ------
    OSError
        If the file can't be written.
    """
    # backslashreplace writes folder names that aren't valid UTF-8 as
    # escapes such as \udcff instead of crashing.
    with open(path, "w", newline="", encoding="utf-8", errors="backslashreplace") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        for dep in dependencies:
            row = []
            for column in COLUMNS:
                row.append(_csv_safe(dep.get(column, "")))
            writer.writerow(row)


def _csv_safe(value: str) -> str:
    """Return value, prefixed with ' if a spreadsheet would run it.

    Package names and versions come from files in the scanned
    repositories, so a value like '=HYPERLINK(...)' must not run when
    sbom.csv is opened.
    """
    if value == "" or value[0] not in FORMULA_PREFIXES:
        return value
    if SCOPED_NPM_NAME.fullmatch(value):
        return value
    return "'" + value


def write_json(dependencies: list, path: str, root: str, repositories: list) -> None:
    """Write the dependencies and repository summaries to a JSON file.

    Parameters
    ----------
    dependencies : list of dict
        The dependency records, written with the same fields as the
        CSV.
    path : str
        File to write. An existing file is overwritten.
    root : str
        The scanned directory, recorded in the document.
    repositories : list of dict
        One summary per scanned repository, see `_scan_repos`.

    Raises
    ------
    OSError
        If the file can't be written.

    Notes
    -----
    The document also records when it was generated, in UTC, and the
    name of the tool.
    """
    rows = []
    for dep in dependencies:
        row = {}
        for column in COLUMNS:
            row[column] = dep.get(column, "")
        rows.append(row)

    document = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "sbom.py",
        "root": os.path.abspath(root),
        "repositories": repositories,
        "dependencies": rows,
    }
    # See write_csv for why backslashreplace is used.
    with open(path, "w", encoding="utf-8", errors="backslashreplace") as f:
        json.dump(document, f, indent=2, ensure_ascii=False)
        f.write("\n")


# --- command line -----------------------------------------------------


def _plural(count: int, singular: str, plural: str) -> str:
    """Return e.g. '1 repository' or '3 repositories'."""
    if count == 1:
        return f"{count} {singular}"
    return f"{count} {plural}"


def _error(message: str) -> None:
    """Print an error message to stderr."""
    print(f"Error: {message}", file=sys.stderr)


def _warning(message: str) -> None:
    """Print a warning to stderr."""
    print(f"Warning: {message}", file=sys.stderr)


def _scan_repos(repos: list) -> tuple:
    """Scan every repository, reporting broken ones instead of stopping.

    A repository without dependency files is skipped with a warning.
    A repository with a broken dependency file is skipped with an
    error.

    Returns
    -------
    dependencies : list of dict
        The dependencies of all repositories that could be read.
    repositories : list of dict
        One summary per repository that was read, with its name,
        path, commit, files and dependency_count.
    failed : bool
        True if any repository couldn't be read.
    """
    dependencies = []
    repositories = []
    failed = False
    for repo in repos:
        try:
            files = find_dependency_files(repo)
            if len(files) == 0:
                _warning(
                    f"no {REQUIREMENTS_FILE} or {PACKAGE_JSON_FILE} in '{repo}', skipping"
                )
                continue
            commit = git_commit(repo)
            repo_dependencies = read_repo(repo)
        except (OSError, DependencyFileError) as e:
            _error(f"skipping '{os.path.basename(repo)}': {e}")
            failed = True
            continue

        for dep in repo_dependencies:
            dep["commit"] = commit
            dependencies.append(dep)
        repositories.append(
            {
                "name": os.path.basename(repo),
                "path": repo,
                "commit": commit,
                "files": files,
                "dependency_count": len(repo_dependencies),
            }
        )
    return dependencies, repositories, failed


def run(argv: list) -> int:
    """Run the command line tool and return its exit code.

    Results are printed to stdout, warnings and errors to stderr.

    Parameters
    ----------
    argv : list of str
        Command line arguments without the program name, as in
        ``sys.argv[1:]``.

    Returns
    -------
    int
        `EXIT_OK` (0) if the SBOM was saved or the help was shown,
        `EXIT_ERROR` (1) if something failed, even if the SBOM was
        saved, or `EXIT_USAGE` (2) for invalid arguments.
    """
    parser = argparse.ArgumentParser(
        prog="sbom.py",
        description=(
            "Scan every git repository directly inside DIRECTORY for "
            f"{REQUIREMENTS_FILE} and {PACKAGE_JSON_FILE}, and save the dependencies "
            f"to {CSV_FILE} and {JSON_FILE} in DIRECTORY."
        ),
    )
    parser.add_argument("directory", help="directory containing the git repositories")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        # argparse has already printed the help text or the usage error.
        if e.code == 0:
            return EXIT_OK
        return EXIT_USAGE
    root = os.path.abspath(args.directory)

    if not os.path.exists(root):
        _error(f"'{root}' does not exist")
        return EXIT_ERROR
    if not os.path.isdir(root):
        _error(f"'{root}' is not a directory")
        return EXIT_ERROR
    try:
        repos = find_repos(root)
    except OSError as e:
        _error(f"could not read '{root}': {e.strerror}")
        return EXIT_ERROR
    if len(repos) == 0:
        message = f"no git repositories found in '{root}'"
        if os.path.exists(os.path.join(root, ".git")):
            message += (
                f"\n'{root}' is itself a git repository. Pass the directory "
                "that contains your repositories instead."
            )
        _error(message)
        return EXIT_ERROR

    print(f"Found {_plural(len(repos), 'repository', 'repositories')} in '{root}'")
    dependencies, repositories, failed = _scan_repos(repos)

    csv_path = os.path.join(root, CSV_FILE)
    json_path = os.path.join(root, JSON_FILE)
    try:
        write_csv(dependencies, csv_path)
        print(f"Saved SBOM in CSV format to '{csv_path}'")
        write_json(dependencies, json_path, root, repositories)
        print(f"Saved SBOM in JSON format to '{json_path}'")
    except OSError as e:
        _error(f"could not write SBOM: {e}")
        return EXIT_ERROR

    if failed:
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
