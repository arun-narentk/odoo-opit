"""Read a saved ``EXPLAIN (FORMAT JSON)`` plan and point out places to look.

The tool never connects to a database and never runs a query. Estimated costs are
planner units, not time.
"""

import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from opit.fingerprint import fingerprint
from opit.model import ValidationError
from opit.normalize import normalize

MANY_ROWS = 1000  # rows thrown away by a filter before a scan is worth a look
ESTIMATE_FACTOR = 10  # actual and estimated rows differ this much
MANY_LOOPS = 100  # inner side of a nested loop repeated this often
MANY_BLOCKS = 1000  # blocks of 8 kB, about 8 MB
MAX_DEPTH = 200


@dataclass(frozen=True, slots=True)
class Note:
    rule: str
    node: str
    relation: str
    observed: str
    investigate: str
    condition: str = ""


@dataclass(frozen=True, slots=True)
class PlanReport:
    analyzed: bool  # the plan holds real run figures, not only estimates
    execution_ms: float | None
    nodes: int
    node_types: tuple[str, ...]
    notes: tuple[Note, ...]
    scans: tuple[str, ...] = ()  # how each table is read
    sql: str = ""  # query shape, only when the plan holds "Query Text" (auto_explain)
    # whole query, only with EXPLAIN (ANALYZE, BUFFERS)
    blocks_hit: float | None = None
    blocks_read: float | None = None


def load_plan(path: Path, max_bytes: int) -> PlanReport:
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as error:
        raise ValidationError(f"cannot read {path}: {error.strerror}") from None
    if len(raw) > max_bytes:
        raise ValidationError(f"{path}: larger than the limit of {max_bytes} bytes")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValidationError(f"{path}: not valid JSON from EXPLAIN (FORMAT JSON)") from None
    if isinstance(document, list) and len(document) == 1:
        document = document[0]
    if not isinstance(document, dict) or not isinstance(document.get("Plan"), dict):
        raise ValidationError(f"{path}: no 'Plan' object. Use EXPLAIN (FORMAT JSON)")
    return analyze_plan(document)


def analyze_plan(document: dict[str, Any]) -> PlanReport:
    nodes = list(_walk(document["Plan"], 0))
    notes: list[Note] = []
    for node in nodes:
        notes += _notes(node)
    execution = document.get("Execution Time")
    return PlanReport(
        analyzed=any("Actual Loops" in node for node in nodes),
        execution_ms=execution if isinstance(execution, int | float) else None,
        nodes=len(nodes),
        node_types=tuple(str(node["Node Type"]) for node in nodes),
        notes=tuple(notes),
        scans=tuple(_scan(node) for node in nodes if "Relation Name" in node),
        sql=_shape(document.get("Query Text")),
        blocks_hit=_number(nodes[0], "Shared Hit Blocks"),
        blocks_read=_number(nodes[0], "Shared Read Blocks"),
    )


def diff_plans(before: PlanReport, after: PlanReport) -> dict[str, Any]:
    """What changed between two plans of what should be the same query."""
    old = Counter((n.rule, n.node, n.relation) for n in before.notes)
    new = Counter((n.rule, n.node, n.relation) for n in after.notes)

    def named(found: Counter[tuple[str, str, str]]) -> list[str]:
        return [
            f"{rule}: {node} {table}".rstrip() for rule, node, table in sorted(found.elements())
        ]

    gone = Counter(before.scans) - Counter(after.scans)
    added = Counter(after.scans) - Counter(before.scans)
    times = (before.execution_ms, after.execution_ms)
    return {
        "shape_changed": before.node_types != after.node_types,
        "reads_before_only": sorted(gone.elements()),
        "reads_after_only": sorted(added.elements()),
        "resolved_notes": named(old - new),
        "new_notes": named(new - old),
        "persistent_notes": named(old & new),
        "execution_ms": list(times),
        # one EXPLAIN without ANALYZE cannot show what a sort or a row count did
        "comparable": before.analyzed == after.analyzed,
    }


def _scan(node: dict[str, Any]) -> str:
    index = f" using {node['Index Name']}" if "Index Name" in node else ""
    return f"{node['Node Type']} on {node['Relation Name']}{index}"


def _shape(text: Any) -> str:
    if not isinstance(text, str):
        return ""
    try:
        return fingerprint(text).sql
    except ValueError:
        return ""


def to_dict(report: PlanReport) -> dict[str, Any]:
    return asdict(report)


def _walk(node: Any, depth: int) -> Iterator[dict[str, Any]]:
    if not isinstance(node, dict) or not isinstance(node.get("Node Type"), str):
        raise ValidationError("plan: a node has no 'Node Type'")
    if depth > MAX_DEPTH:
        raise ValidationError("plan: nested too deeply")
    yield node
    children = node.get("Plans", [])
    if not isinstance(children, list):
        raise ValidationError("plan: 'Plans' is not a list")
    for child in children:
        yield from _walk(child, depth + 1)


def _number(node: dict[str, Any], key: str) -> float | None:
    value = node.get(key)
    return value if isinstance(value, int | float) else None


def _condition(node: dict[str, Any]) -> str:
    """The filter or join condition with values masked."""
    for key in ("Filter", "Index Cond", "Hash Cond", "Join Filter"):
        if isinstance(node.get(key), str):
            try:
                return normalize(node[key]).sql
            except ValueError:
                return "(condition not shown)"
    return ""


def _notes(node: dict[str, Any]) -> Iterator[Note]:
    kind = node["Node Type"]
    relation = str(node.get("Relation Name", ""))
    loops = _number(node, "Actual Loops")
    actual = _number(node, "Actual Rows")
    estimated = _number(node, "Plan Rows")
    removed = _number(node, "Rows Removed by Filter")
    condition = _condition(node)

    def note(rule: str, observed: str, investigate: str) -> Note:
        return Note(rule, kind, relation, observed, investigate, condition)

    if kind == "Seq Scan" and removed is not None and removed >= MANY_ROWS:
        yield note(
            "seq_scan",
            f"read the table and threw away {removed:.0f} rows per loop",
            "See how selective the filter is. An index may help; measure before and after.",
        )
    if loops and actual is not None and estimated is not None:
        small, large = sorted((max(actual, 1), max(estimated, 1)))
        if large / small >= ESTIMATE_FACTOR:
            yield note(
                "row_estimate",
                f"planner expected {estimated:.0f} rows, got {actual:.0f} per loop",
                "Check table statistics (ANALYZE) and columns that depend on each other.",
            )
    if kind == "Nested Loop":
        for child in node.get("Plans", [])[1:]:
            repeats = _number(child, "Actual Loops")
            if repeats is not None and repeats >= MANY_LOOPS:
                yield note(
                    "nested_loop",
                    f"inner side ran {repeats:.0f} times",
                    "Fine with a cheap index lookup. Check the outer row estimate if it is slow.",
                )
    read = _number(node, "Shared Read Blocks")
    if relation and read is not None and read >= MANY_BLOCKS:
        yield note(
            "buffer_reads",
            f"{read:.0f} blocks were not in shared buffers",
            "They may come from the system cache or disk. Run again and see if it stays high.",
        )
    spilled = _number(node, "Temp Written Blocks")
    if kind == "Hash" and spilled:
        yield note(
            "temp_blocks",
            f"wrote {spilled:.0f} temporary blocks",
            "Join fewer rows, or check work_mem for this kind of query.",
        )
    if node.get("Sort Space Type") == "Disk":
        yield note(
            "disk_sort",
            f"sort used {node.get('Sort Space Used', '?')} kB on disk",
            "Sort fewer rows or columns, or check work_mem for this kind of query.",
        )
