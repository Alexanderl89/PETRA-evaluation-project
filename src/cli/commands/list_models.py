"""The `list-models` command: print the models the configured server offers."""
import typer

from src.llm_clients import ModelRegistry


def list_models() -> None:
    """Show the models the configured server offers, with the default marked and each one's context size."""
    registry = ModelRegistry()
    typer.echo(f"Endpoint: {registry.base_url}")
    if not registry.models:
        typer.echo("No models found.", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Available models ({len(registry.models)}):")
    width = max(len(name) for name in registry.models) + len(" (default)")
    for name in registry.models:
        is_default = name == registry.default_model
        label = f"{name}{' (default)' if is_default else ''}"
        context = registry.server_limits(name)[0]
        size = f"{context:,} tokens per request" if context else "context unknown"
        typer.echo(f"  {'*' if is_default else ' '} {label:<{width}}  {size}")
