"""Build every output path from the project folder, the current base (model) folder and a host."""
#   <project>/startup.log                      project_file("startup.log")
#   <project>/metadata/<host>.json             metadata_file(host), the report's data per host
#   <project>/<base>/                          base folder (the model's), set with set_relative_base(...)
#   <project>/<base>/<name>.log|_state.json    files without a host (e.g. the ranking)
#   <project>/<base>/<host>/<name>...          files of one target
import tempfile
from pathlib import Path
from typing import Callable, ClassVar, Optional

from src.config import AppConfig, get_config
from .filenames import to_filename, to_dirname


class PathHandler:
    """Creates output folders on first use and builds the file paths in them."""
    to_filename: Callable[[str], str] = staticmethod(to_filename)
    to_dirname: Callable[[str], str] = staticmethod(to_dirname)

    # (config it belongs to, base relative to the project): a new config (new run) starts at the project.
    _relative_base: ClassVar[Optional[tuple[AppConfig, Path]]] = None
    _validated: ClassVar[set[Path]] = set()

    # ---- folders -----------------------------------------------------------

    @classmethod
    def _ready(cls, path: Path) -> Path:
        """Create `path` and check it is a writable folder, once per path."""
        if path in cls._validated:
            return path
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise OSError(f"Could not create output directory: {path}") from exc
        if not path.is_dir():
            raise NotADirectoryError(f"'{path}' exists but is not a directory.")
        try:
            with tempfile.NamedTemporaryFile(dir=path, delete=True):
                pass
        except OSError as exc:
            raise PermissionError(f"Output directory is not writable: {path}") from exc
        cls._validated.add(path)
        return path

    @classmethod
    def project(cls) -> Path:
        """The project folder."""
        return cls._ready(get_config().project_path)

    @classmethod
    def set_relative_base(cls, relative: Optional[str | Path]) -> Path:
        """Make `<project>/<relative>` the base folder from now on (None: the project folder)."""
        cls._relative_base = (get_config(), Path(relative)) if relative else None
        return cls.base()

    @classmethod
    def base(cls) -> Path:
        """The current base folder: the one set for this run's config, else the project folder."""
        config = get_config()
        if cls._relative_base and cls._relative_base[0] is config:
            return cls._ready(config.project_path / cls._relative_base[1])
        return cls.project()

    @classmethod
    def folder(cls, host: Optional[str] = None) -> Path:
        """The target's folder in the base folder, or the base folder itself without a host."""
        return cls._ready(cls.base() / cls.to_filename(host)) if host else cls.base()

    # ---- files -------------------------------------------------------------

    @classmethod
    def log_file(cls, name: str = "run", host: Optional[str] = None) -> Path:
        """`<name>.log` in the target's folder (or the base folder)."""
        return cls.folder(host) / f"{name}.log"

    @classmethod
    def trace_file(cls, name: str, host: Optional[str] = None) -> Path:
        """`<name>_trace.jsonl` in the target's folder (or the base folder)."""
        return cls.folder(host) / f"{name}_trace.jsonl"

    @classmethod
    def state_file(cls, name: str, host: Optional[str] = None) -> Path:
        """`<name>_state.json` in the target's folder (or the base folder)."""
        return cls.folder(host) / f"{name}_state.json"

    @classmethod
    def project_file(cls, filename: str) -> Path:
        """`filename` in the project folder."""
        return cls.project() / filename

    @classmethod
    def metadata_file(cls, host: str) -> Path:
        """The host's report data file under <project>/metadata/."""
        return cls._ready(cls.project() / "metadata") / f"{cls.to_filename(host)}.json"
