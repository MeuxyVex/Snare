"""Query fields shared by the HTML and JSON finding review."""

from typing import Annotated

from fastapi import Query

from snare.report.explain import MAX_CONTEXT_RADIUS

FindingIdQuery = Annotated[str, Query(min_length=1)]
ContextRadiusQuery = Annotated[int, Query(ge=0, le=MAX_CONTEXT_RADIUS)]
