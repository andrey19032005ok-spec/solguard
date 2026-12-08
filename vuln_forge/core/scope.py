"""Strict contest scope parsing shared by the Centurion audit pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Scope:
    root: Path
    files: frozenset[Path]

    @classmethod
    def from_file(cls, scope_file: str | Path, project_root: str | Path) -> "Scope":
        root = Path(project_root).resolve()
        path = Path(scope_file)
        if not path.is_absolute():
            path = Path.cwd() / path
        text = path.read_text(encoding="utf-8-sig")
        files: set[Path] = set()
        for index, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            relative = Path(line)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError(
                    f"scope file {path}:{index} must be relative to the project root"
                )
            if relative.suffix.lower() != ".sol":
                raise ValueError(f"scope file {path}:{index} is not a .sol file")
            full = (root / relative).resolve()
            if not full.is_file():
                raise ValueError(f"scope file {path}:{index} does not exist: {line}")
            if root not in full.parents and full != root:
                raise ValueError(f"scope file {path}:{index} escapes the project root")
            files.add(full)
        if not files:
            raise ValueError(f"scope file {path} contains no .sol paths")
        return cls(root=root, files=frozenset(files))

    def contains(self, path: str | Path) -> bool:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        return candidate.resolve() in self.files

    @property
    def relative_paths(self) -> list[str]:
        return sorted(
            str(path.relative_to(self.root)).replace("\\", "/")
            for path in self.files
        )

    def __len__(self) -> int:
        return len(self.files)
