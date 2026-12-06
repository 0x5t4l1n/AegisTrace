"""Source-level collector interface for the Linux agent."""

from typing import Literal, Protocol

Category = Literal["system", "processes", "packages", "security"]
COLLECTOR_API_VERSION = 1


class CollectorV1[Observation](Protocol):
    """Return observations conforming to the selected v1 category schema."""

    def __call__(self) -> Observation: ...
