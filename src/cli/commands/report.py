"""The `report` command: rebuild a project's report pages from the files on disk, without running any model."""
import typer

from src.config import project_dir
from src.html_printing.report import build_report
from ..cli_options import ProjectPathOption


def report(project_path: ProjectPathOption = None) -> None:
    """Rebuild the report (Targetanalysis.html and each model's page) of an existing project from disk."""
    if not project_path:
        typer.echo("Give the project with -o/--project.", err=True)
        raise typer.Exit(code=1)
    project = project_dir(project_path)
    if not project.is_dir():
        typer.echo(f"No project folder at {project}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Report written: {build_report(project)}")
