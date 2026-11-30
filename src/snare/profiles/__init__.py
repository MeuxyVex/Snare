"""Declarative analysis profiles for offline findings."""

from pathlib import Path
from typing import Annotated

import typer
import yaml
from pydantic import Field, ValidationError

from snare.models import Artifact, DottedType, Finding
from snare.profiles.behaviours import Behaviour

app = typer.Typer(help="Validate offline game profiles.")
NonBlank = Annotated[str, Field(pattern=r"\S")]


class RuleMatch(Artifact):
    type: DottedType
    module: NonBlank | None = None


class Rule(Artifact):
    when: RuleMatch
    means: Behaviour


class Profile(Artifact):
    game: NonBlank
    version: NonBlank
    rules: list[Rule]


def load_profile(path: Path) -> Profile:
    """Validate safe YAML data before applying rules."""
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError as error:
        raise ValueError(f"{path}: {error}") from error
    try:
        return Profile.model_validate(value)
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        raise ValueError(f"{path}: {field}: {issue['msg']}") from error


def label_finding(finding: Finding, profile: Profile) -> Finding:
    """Apply the first matching label to an unlabeled finding."""
    if finding.behaviour is not None:
        return finding
    found_module = finding.target.get("module")
    for rule in profile.rules:
        if finding.type != rule.when.type:
            continue
        module = rule.when.module
        if module is not None and (
            not isinstance(found_module, str)
            or found_module.casefold() != module.casefold()
        ):
            continue
        return finding.model_copy(update={"behaviour": rule.means})
    return finding


@app.command()
def check(
    profile: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
) -> None:
    """Validate a YAML profile and print its name and rule count."""
    try:
        parsed = load_profile(profile)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to load profile: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(
        f"Profile valid: {parsed.game} {parsed.version} ({len(parsed.rules)} rules)"
    )
