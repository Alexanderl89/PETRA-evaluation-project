"""The typer app: global options and the registered commands."""
import typer
import logging
from dataclasses import dataclass
from src.logging_setup import configure_logging
from .cli_options import (
    DebugOption,ForceOption
)
from .commands import (
    nessus_analysis,
    diagram,
    list_models,
    show_trace,
    report
    )

app = typer.Typer(
    help=(
        "AI-powered security-assessment agent. Analyse a Nessus report "
        "(nessus-analysis) through a per-target pipeline that triages and "
        "enriches findings and can prioritise them across targets. "
        "For authorized testing only."
    ),
    add_completion=True,
    no_args_is_help=True,
    suggest_commands=True,
    context_settings={"help_option_names": ["-h", "--help"]}
)

logger = logging.getLogger("APP")

@dataclass
class GlobalState:
    """The global options, handed to the commands through the typer context."""
    force: bool = False

@app.callback()
def main(
    ctx: typer.Context,
    force: ForceOption = False,
    debug: DebugOption = False,
    ) -> None:
    """Store the global options for the command and set up logging."""
    ctx.obj = GlobalState(force=force)
    configure_logging(debug=debug)


app.command(name="nessus-analysis",no_args_is_help=True)(nessus_analysis)
app.command(name="diagram")(diagram)
app.command(name="list-models")(list_models)
app.command(name="show-trace", no_args_is_help=True)(show_trace)
app.command(name="report", no_args_is_help=True)(report)