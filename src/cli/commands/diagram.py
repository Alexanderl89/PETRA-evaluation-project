"""The `diagram` command: save each pipeline's graph as an image."""
import logging
from typing import Annotated, Optional

import typer

from src.graphs import save_all_diagrams

logger = logging.getLogger("APP")

OutDirOption = Annotated[
    str,
    typer.Option("-o", "--out-dir", help="Directory to write the diagrams into."),
]


def diagram(out_dir: OutDirOption = "diagrams") -> None:
    """Save the pipeline graph (nessus_analysis) as a PNG in OUT_DIR."""
    written = save_all_diagrams(out_dir)
    for name, path in written.items():
        typer.echo(f"{name}: {path}")
