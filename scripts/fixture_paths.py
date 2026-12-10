"""File-boundary helpers for isolated, local fixture tools."""
import os
from pathlib import Path
import tempfile

REPO = Path(__file__).resolve().parent.parent


def bounded_directory(argument, *, additional=None):
    """Allow project scratch or OS temporary paths and one explicit fixture directory."""
    candidate = Path(argument)
    if ".." in candidate.parts:
        raise ValueError("Parent traversal is not allowed in fixture paths")
    absolute = candidate.absolute()
    resolved = absolute.resolve()
    # /tmp and /var on macOS have system-defined aliases. Preserve those,
    # but reject any user-supplied symlink below a trusted scratch root.
    roots = (Path(tempfile.gettempdir()), Path("/tmp"), REPO / "evidence" / "local")
    for alias in roots:
        root = alias.resolve()
        for base in (alias, root):
            if absolute != base and absolute.is_relative_to(base):
                if root.joinpath(absolute.relative_to(base)) != resolved:
                    raise ValueError("Fixture directory crosses an unexpected symbolic link")
                return resolved
    if additional is not None and absolute == additional and resolved == additional:
        return resolved
    raise ValueError("Use a fresh subdirectory under the OS temporary directory or evidence/local")


def fixture_file(directory, name):
    if Path(name).name != name or name in {"", ".", ".."}:
        raise ValueError("Expected a literal fixture filename")
    path = directory / name
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Refusing to use a fixture symlink or non-file")
    return path


def replace_file(directory, name, data):
    """Write a fresh 0600 inode and atomically replace the named fixture."""
    target = fixture_file(directory, name)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
