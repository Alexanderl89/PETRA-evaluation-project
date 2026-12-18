"""The typer option types shared by the commands."""
from typing import List, Optional
from typing_extensions import Annotated
import typer


#----------------------------
# Nessus recon
#----------------------------
IPTargetInputOption = Annotated[
    Optional[str],
    typer.Option("--target", help="IP address(es) or CIDR range(s) (comma-separated)")
]
IPTargetFileOption = Annotated[
    Optional[str],
    typer.Option("--target-file", help="File containing IPs/ranges (one per line)")
]
NessusReportOption = Annotated[
    Optional[str],
    typer.Option("-r","--report",help="Nessus report file to scan. Needed on a project's first run only: "
                 "later runs use the report data saved in the project")
]
PrioritizeOption = Annotated[
    bool,
    typer.Option("-p","--prioritize",help="After per-target analysis, rank all enriched findings across targets into one global priority list")
]
RerankOption = Annotated[
    bool,
    typer.Option("--rerank", help="Rank again even if a ranking exists, without rerunning finished targets (needs all targets finished)")
]
AllModelsOption = Annotated[
    bool,
    typer.Option("-am", "--all-models", help="Run the pipeline once for every model the endpoint lists")
]
ModelOption = Annotated[
    Optional[List[str]],
    typer.Option("-m", "--model", help="Run only these models: repeat -m or separate with commas (not with --all-models)")
]

#----------------------------
# Default
#----------------------------
ForceOption = Annotated[
    bool,
    typer.Option("-f", "--force", help="Force new run (overwrite/re-run existing results)")
]

DebugOption = Annotated[
    bool,
    typer.Option("-db", "--debug", help="Enable debug logging")
]

ProjectPathOption = Annotated[
    Optional[str],
    typer.Option("-o", "--project", help="Project folder. A plain name goes under output/. (Default output/<TIMESTAMP>)")
]

