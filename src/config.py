"""The run settings, set once at startup from the CLI options."""
from pathlib import Path
from datetime import datetime
from typing import ClassVar, Optional
import logging

logger = logging.getLogger("APP")


class AppConfig:
    """One per process: the CLI run settings and the project folder (which PathHandler creates)."""
    _instance: ClassVar[Optional["AppConfig"]] = None

    def __new__(cls, *args, **kwargs):
        """Return the single shared instance, creating it the first time."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(
        self,
        force: bool = False,
        project_path: Optional[str] = None,
    ):
        """Store the settings once (later calls do nothing); no project means output/<timestamp>."""
        if getattr(self, "_initialized", False):
            return

        self.force = force
        self.project_path: Path = project_dir(project_path or datetime.now().strftime("%Y%m%d_%H%M%S"))
        self._initialized = True


def project_dir(name: str) -> Path:
    """The project folder for a --project value: a plain name goes under output/, an absolute or ~ path is used as given."""
    return Path.cwd() / "output" / Path(name).expanduser()


def init_config(**kwargs) -> AppConfig:
    """Create the run settings from the parsed CLI options; called once at startup."""
    return AppConfig(**kwargs)


def get_config() -> AppConfig:
    """The run settings; raises if init_config has not been called."""
    if AppConfig._instance is None:
        raise RuntimeError("AppConfig has not been initialized. Call init_config() first.")
    return AppConfig._instance
