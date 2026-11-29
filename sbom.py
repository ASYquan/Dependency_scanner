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
import string
import sys
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone

# Checked before the imports below, which fail on older versions.
if sys.version_info < (3, 10):
    sys.exit(
        f"Error: sbom.py requires Python 3.10 or newer, "
        f"this is Python {sys.version.split()[0]}"
    )

from typing import TypedDict  # noqa: E402

from dependency_reader import (  # noqa: E402
    PACKAGE_JSON_FILE,
    REQUIREMENTS_FILE,
    Dependency,
    DependencyFileError,
    StrPath,
    find_dependency_files,
    parse_package_json,
    parse_package_lock,
    parse_requirements,
    read_repo,
)

__all__ = [
    "Dependency",
    "DependencyFileError",
    "RepositoryInfo",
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
# left as they are.
SCOPED_NPM_NAME = re.compile(r"@[a-z0-9~-][a-z0-9._~-]*/[a-z0-9~-][a-z0-9._~-]*")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2


class RepositoryInfo(TypedDict):
    """Summary of one scanned repository, as written to sbom.json.

    Attributes
    ----------
    name : str
        Name of the repository directory.
    path : str
        Absolute path of the repository.
    commit : str
        Commit hash of HEAD, or "" if it is unknown.
    files : list of str
        Absolute paths of the dependency files that were read.
    dependency_count : int
        Number of dependencies found in the repository.
    """

    name: str
    path: str
    commit: str
    files: list[str]
    dependency_count: int


# --- repositories -----------------------------------------------------


def find_repos(root: StrPath) -> list[str]:
    """Return the git repositories directly inside a directory.

    A subdirectory counts as a repository if it contains ``.git``,
    either a directory or a file (worktrees and submodules).

    Parameters
    ----------
    root : str or os.PathLike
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
    repos: list[str] = []
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.is_dir() and os.path.exists(os.path.join(entry.path, ".git")):
                repos.append(entry.path)
    return sorted(repos)


def scan(root: StrPath) -> list[Dependency]:
    """Return the dependencies of every repository inside a directory.

    Unlike the command line tool, broken repositories are not skipped.

    Parameters
    ----------
    root : str or os.PathLike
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
    dependencies: list[Dependency] = []
    for repo in find_repos(root):
        dependencies.extend(_scan_repo(repo))
    return dependencies


def _scan_repo(repo: str, commit: str | None = None) -> list[Dependency]:
    """Return a repository's dependencies, tagged with its commit.

    The commit is read from the repository unless it is given.
    """
    if commit is None:
        commit = git_commit(repo)
    dependencies = read_repo(repo)
    for dep in dependencies:
        dep["commit"] = commit
    return dependencies


# --- git commit -------------------------------------------------------


def git_commit(repo_path: StrPath) -> str:
    """Return the commit hash HEAD points to.

    Reads the files in ``.git`` directly instead of running git:
    ``HEAD``, the ref files and ``packed-refs``. A ``.git`` file, as
    used by worktrees and submodules, is followed.

    Parameters
    ----------
    repo_path : str or os.PathLike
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
    # Follow symbolic refs, with a limit in case of a loop.
    for _ in range(10):
        if value is None:
            return ""
        if not value.startswith("ref:"):
            return value if _is_hash(value) else ""
        value = _read_ref(git_dir, common_dir, value[4:].strip())
    return ""


def _git_dir(repo_path: StrPath) -> str | None:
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

    Refs containing '..' are rejected, so a crafted HEAD can't make
    the tool read files outside the git directory.
    """
    if ".." in ref.split("/"):
        return None
    for base in dict.fromkeys((git_dir, common_dir)):
        value = _read_first_line(os.path.join(base, *ref.split("/")))
        if value:
            return value
    return _packed_ref(common_dir, ref)


def _packed_ref(git_dir: str, ref: str) -> str | None:
    """Look up a ref in packed-refs, where git stores refs in bulk."""
    try:
        with open(os.path.join(git_dir, "packed-refs"), encoding="utf-8") as f:
            for line in f:
                if line.startswith(("#", "^")):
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
    return len(value) in (40, 64) and all(c in string.hexdigits for c in value)


# --- output -----------------------------------------------------------


def write_csv(dependencies: Iterable[Dependency], path: StrPath) -> None:
    """Write the dependencies to a CSV file, one row per dependency.

    The columns are those in `COLUMNS`; missing fields are left empty.
    Values a spreadsheet would run as a formula get a ``'`` in front.

    Parameters
    ----------
    dependencies : iterable of dict
        The dependency records.
    path : str or os.PathLike
        File to write. An existing file is overwritten.

    Raises
    ------
    OSError
        If the file can't be written.
    """
    with open(path, "w", newline="", encoding="utf-8", errors="backslashreplace") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for dep in dependencies:
            writer.writerow({col: _csv_safe(dep.get(col, "")) for col in COLUMNS})


def _csv_safe(value: str) -> str:
    """Return value, prefixed with ' if a spreadsheet would run it.

    Package names and versions come from files in the scanned
    repositories, so a value like '=HYPERLINK(...)' must not run when
    sbom.csv is opened.
    """
    if value.startswith(FORMULA_PREFIXES) and not SCOPED_NPM_NAME.fullmatch(value):
        return "'" + value
    return value


def write_json(
    dependencies: Iterable[Dependency],
    path: StrPath,
    root: StrPath,
    repositories: Iterable[RepositoryInfo] = (),
) -> None:
    """Write the dependencies and repository summaries to a JSON file.

    Parameters
    ----------
    dependencies : iterable of dict
        The dependency records, written with the same fields as the
        CSV.
    path : str or os.PathLike
        File to write. An existing file is overwritten.
    root : str or os.PathLike
        The scanned directory, recorded in the document.
    repositories : iterable of RepositoryInfo, optional
        Summaries of the scanned repositories.

    Raises
    ------
    OSError
        If the file can't be written.

    Notes
    -----
    The document also records when it was generated, in UTC, and the
    name of the tool.
    """
    document = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "sbom.py",
        "root": os.path.abspath(root),
        "repositories": list(repositories),
        "dependencies": [{col: dep.get(col, "") for col in COLUMNS} for dep in dependencies],
    }
    # backslashreplace writes file names that aren't valid UTF-8 as
    # escapes such as \udcff instead of failing.
    with open(path, "w", encoding="utf-8", errors="backslashreplace") as f:
        json.dump(document, f, indent=2, ensure_ascii=False)
        f.write("\n")


# --- command line -----------------------------------------------------


def _plural(count: int, singular: str, plural: str) -> str:
    """Return e.g. '1 repository' or '3 repositories'."""
    return f"{count} {singular if count == 1 else plural}"


def _error(message: str) -> None:
    """Print an error message to stderr."""
    print(f"Error: {message}", file=sys.stderr)


def _warning(message: str) -> None:
    """Print a warning to stderr."""
    print(f"Warning: {message}", file=sys.stderr)


class _Exit(Exception):
    """Raised to stop the tool with an exit code and a message.

    Parameters
    ----------
    code : int
        Exit code for `run` to return.
    message : str, optional
        Error message to print, if any.
    """

    def __init__(self, code: int, message: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _parse_args(argv: Sequence[str]) -> str:
    """Return the absolute path of the directory argument.

    Raises
    ------
    _Exit
        After argparse has printed the help text or a usage error.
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
        raise _Exit(EXIT_OK if e.code == 0 else EXIT_USAGE) from None
    directory: str = args.directory
    return os.path.abspath(directory)


def _find_repos_in(root: str) -> list[str]:
    """Return the repositories in root, like `find_repos`.

    Raises
    ------
    _Exit
        With a helpful message if `root` doesn't exist, isn't a
        directory, can't be read or contains no repositories.
    """
    if not os.path.exists(root):
        raise _Exit(EXIT_ERROR, f"'{root}' does not exist")
    if not os.path.isdir(root):
        raise _Exit(EXIT_ERROR, f"'{root}' is not a directory")
    try:
        repos = find_repos(root)
    except OSError as e:
        raise _Exit(EXIT_ERROR, f"could not read '{root}': {e.strerror}") from e
    if not repos:
        raise _Exit(EXIT_ERROR, _no_repos_message(root))
    return repos


def _no_repos_message(root: str) -> str:
    """Return the error message for a directory without repositories.

    If `root` is itself a repository, a hint says what to pass instead.
    """
    message = f"no git repositories found in '{root}'"
    if os.path.exists(os.path.join(root, ".git")):
        message += (
            f"\n'{root}' is itself a git repository. Pass the directory that "
            "contains your repositories instead."
        )
    return message


def _read_repo_info(repo: str) -> tuple[list[Dependency], RepositoryInfo] | None:
    """Return a repository's dependencies and summary.

    Returns
    -------
    tuple of (list of dict, RepositoryInfo) or None
        None, after a warning, if the repository has no dependency
        files.

    Raises
    ------
    OSError
        If the repository can't be read.
    DependencyFileError
        If a dependency file can't be read or parsed.
    """
    files = find_dependency_files(repo)
    if not files:
        _warning(f"no {REQUIREMENTS_FILE} or {PACKAGE_JSON_FILE} in '{repo}', skipping")
        return None
    commit = git_commit(repo)
    dependencies = _scan_repo(repo, commit)
    info: RepositoryInfo = {
        "name": os.path.basename(repo),
        "path": repo,
        "commit": commit,
        "files": files,
        "dependency_count": len(dependencies),
    }
    return dependencies, info


def _scan_repos(
    repos: Iterable[str],
) -> tuple[list[Dependency], list[RepositoryInfo], bool]:
    """Scan every repository, reporting broken ones instead of stopping.

    Returns
    -------
    dependencies : list of dict
        The dependencies of all repositories that could be read.
    repositories : list of RepositoryInfo
        Summaries of those repositories.
    failed : bool
        True if any repository couldn't be read.
    """
    dependencies: list[Dependency] = []
    repositories: list[RepositoryInfo] = []
    failed = False
    for repo in repos:
        try:
            result = _read_repo_info(repo)
        except (OSError, DependencyFileError) as e:
            _error(f"skipping '{os.path.basename(repo)}': {e}")
            failed = True
            continue
        if result is not None:
            dependencies.extend(result[0])
            repositories.append(result[1])
    return dependencies, repositories, failed


def _save(
    root: str, dependencies: list[Dependency], repositories: list[RepositoryInfo]
) -> None:
    """Write sbom.csv and sbom.json into root and print their paths.

    Raises
    ------
    _Exit
        If either file can't be written.
    """
    csv_path = os.path.join(root, CSV_FILE)
    json_path = os.path.join(root, JSON_FILE)
    try:
        write_csv(dependencies, csv_path)
        print(f"Saved SBOM in CSV format to '{csv_path}'")
        write_json(dependencies, json_path, root, repositories)
        print(f"Saved SBOM in JSON format to '{json_path}'")
    except OSError as e:
        raise _Exit(EXIT_ERROR, f"could not write SBOM: {e}") from e


def run(argv: Sequence[str]) -> int:
    """Run the command line tool and return its exit code.

    Results are printed to stdout, warnings and errors to stderr.

    Parameters
    ----------
    argv : sequence of str
        Command line arguments without the program name, as in
        ``sys.argv[1:]``.

    Returns
    -------
    int
        `EXIT_OK` (0) if the SBOM was saved or the help was shown,
        `EXIT_ERROR` (1) if something failed, even if the SBOM was
        saved, or `EXIT_USAGE` (2) for invalid arguments.
    """
    try:
        root = _parse_args(argv)
        repos = _find_repos_in(root)
        print(f"Found {_plural(len(repos), 'repository', 'repositories')} in '{root}'")
        dependencies, repositories, failed = _scan_repos(repos)
        _save(root, dependencies, repositories)
    except _Exit as e:
        if e.message:
            _error(e.message)
        return e.code
    return EXIT_ERROR if failed else EXIT_OK


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
