"""Declarative analysis profiles for offline findings."""

from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

import typer
import yaml
from pydantic import Field, FiniteFloat, JsonValue, ValidationError

from snare.models import Artifact, DottedType, Finding
from snare.profiles.behaviours import Behaviour
from snare.runs import load_findings

app = typer.Typer(help="Validate game profiles and explain offline rule matches.")
NonBlank = Annotated[str, Field(pattern=r"\S")]
RuleValue = str | bool | int | FiniteFloat | None


class RuleMatch(Artifact):
    type: DottedType
    module: NonBlank | None = None
    target: dict[NonBlank, RuleValue] = Field(default_factory=dict)
    destination: dict[NonBlank, RuleValue] = Field(default_factory=dict)


class Rule(Artifact):
    when: RuleMatch
    means: Behaviour


class Profile(Artifact):
    game: NonBlank
    version: NonBlank
    rules: list[Rule]


class MatchedRule(Artifact):
    number: int
    means: Behaviour


class FindingRuleExplanation(Artifact):
    finding_id: str
    type: DottedType
    recorded_behaviour: str | None
    matching_rules: list[MatchedRule]


class ProfileExplanation(Artifact):
    game: str
    version: str
    findings: list[FindingRuleExplanation]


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


def _matches_fields(
    actual: dict[str, JsonValue], expected: dict[str, RuleValue]
) -> bool:
    return all(
        field in actual
        and type(actual[field]) is type(value)
        and actual[field] == value
        for field, value in expected.items()
    )


def matching_rules(finding: Finding, profile: Profile) -> Iterator[MatchedRule]:
    found_module = finding.target.get("module")
    for number, rule in enumerate(profile.rules, start=1):
        if finding.type != rule.when.type:
            continue
        module = rule.when.module
        if module is not None and (
            not isinstance(found_module, str)
            or found_module.casefold() != module.casefold()
        ):
            continue
        if _matches_fields(finding.target, rule.when.target) and _matches_fields(
            finding.destination or {}, rule.when.destination
        ):
            yield MatchedRule(number=number, means=rule.means)


def label_finding(finding: Finding, profile: Profile) -> Finding:
    """Apply the first matching label to an unlabeled finding."""
    if finding.behaviour is not None:
        return finding
    rule = next(matching_rules(finding, profile), None)
    return finding.model_copy(update={"behaviour": rule.means}) if rule else finding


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


@app.command()
def explain(
    profile: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    findings: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
) -> None:
    """Explain which profile rules match each finding in the given JSON file."""
    try:
        parsed = load_profile(profile)
        entries = load_findings(findings)
    except ValidationError as error:
        field = ".".join(map(str, error.errors(include_input=False)[0]["loc"]))
        typer.echo(
            f"Unable to explain findings: {findings} has invalid {field or 'data'}.",
            err=True,
        )
        raise typer.Exit(1) from error
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to explain findings: {error}", err=True)
        raise typer.Exit(1) from error
    result = ProfileExplanation(
        game=parsed.game,
        version=parsed.version,
        findings=[
            FindingRuleExplanation(
                finding_id=finding.id,
                type=finding.type,
                recorded_behaviour=finding.behaviour,
                matching_rules=list(matching_rules(finding, parsed)),
            )
            for finding in entries
        ],
    )
    typer.echo(result.model_dump_json(indent=2))
