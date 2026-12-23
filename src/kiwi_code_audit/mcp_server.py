"""Optional MCP server. Restricted to one explicitly configured local root."""
from __future__ import annotations
import os
from pathlib import Path
from typing import Any
from . import __version__
from .scanner import scan_project, Limits
from .policy import apply_policy
from .rules import RULES
from dataclasses import asdict
from .paths import is_link


def allowed_project(name: str) -> Path:
    configured = os.environ.get("KIWI_AUDIT_ROOT")
    if not configured:
        raise ValueError("KIWI_AUDIT_ROOT must be configured")
    from .paths import resolve_project
    return resolve_project(Path(configured), name)


def build_server():
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations

    server = FastMCP("kiwi-code-audit", instructions="Read-only local source audit. Findings are review candidates, not proof of vulnerabilities.")

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def audit_project(project: str = ".", fail_on: str = "high") -> dict[str, Any]:
        """Inspect a relative project under KIWI_AUDIT_ROOT; never executes code or returns source excerpts."""
        try:
            return apply_policy(scan_project(allowed_project(project), Limits(max_findings=250)), {"fail_on": fail_on})
        except (OSError, ValueError, TypeError, RecursionError, MemoryError):
            return {"schema_version": "2", "tool_version": __version__, "complete": False, "result": "incomplete", "error": "Project unavailable, denied, or invalid policy."}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def list_rules() -> dict[str, Any]:
        """Return the static built-in rule catalog; no filesystem access."""
        return {"rules": [asdict(RULES[k]) for k in sorted(RULES)]}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def audit_projects(projects: list[str], fail_on: str = "high") -> dict[str, Any]:
        """Audit up to five explicit relative projects, with independent bounded scans."""
        if not projects or len(projects) > 5 or len(set(projects)) != len(projects):
            return {"result": "incomplete", "error": "Provide one to five distinct project names."}
        results = []
        for project in projects:
            try:
                result = apply_policy(scan_project(allowed_project(project), Limits(max_files=1000,max_total_bytes=8*1024*1024,max_entries=10000,max_findings=100)), {"fail_on": fail_on})
            except (OSError, ValueError, TypeError, RecursionError, MemoryError):
                result = {"schema_version":"2","tool_version":__version__,"complete":False,"result":"incomplete","error":"Project unavailable or denied."}
            results.append(result)
        status = "incomplete" if any(x["result"] == "incomplete" for x in results) else ("fail" if any(x["result"] == "fail" for x in results) else "pass")
        return {"result": status, "reports": results}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def plan_project(project: str = ".", profile: str = "generic", phase: str = "standard") -> dict[str, Any]:
        """Detect project stacks and suggest engines/checks; never runs tools."""
        from .planner import plan_project as plan
        try:
            return plan(allowed_project(project), profile, phase)
        except (OSError, ValueError, TypeError, RecursionError, MemoryError):
            return {"inventory_complete":False,"error":"Project unavailable or denied."}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def review_compact(project: str = ".", max_groups: int = 12) -> dict[str, Any]:
        """Return bounded prioritized repair tasks; no source excerpts or automatic fixes."""
        from .workspace import review_project
        try:
            return review_project(allowed_project(project),max_groups=max_groups,
                                  limits=Limits(max_files=1000,max_total_bytes=8*1024*1024,max_entries=10000,max_findings=250))
        except (OSError, ValueError, TypeError, RecursionError, MemoryError):
            return {"result":"incomplete","release_eligible":False,"error":"Project unavailable or denied."}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def review_changes(project: str, paths: list[str], max_groups: int = 12) -> dict[str, Any]:
        """Review up to 200 existing canonical relative paths; cannot authorize a release."""
        from .workspace import review_project
        try:
            if not paths or len(paths)>200:
                raise ValueError("Selected file limit")
            return review_project(allowed_project(project),changed_paths=paths,max_groups=max_groups,
                                  limits=Limits(max_files=200,max_total_bytes=8*1024*1024,max_entries=1000,max_findings=250))
        except (OSError, ValueError, TypeError, RecursionError, MemoryError):
            return {"result":"incomplete","release_eligible":False,"error":"Project or selection unavailable or denied."}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def analyze_structure(project: str = ".") -> dict[str, Any]:
        """Inspect bounded static Python module relationships; never executes target code."""
        from .insights import structure, bounded_agent_result
        try:
            return bounded_agent_result(structure(allowed_project(project)))
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def impacted_files(project: str, paths: list[str]) -> dict[str, Any]:
        """Find observed reverse Python imports; never authorizes skipping tests."""
        from .insights import impact, bounded_agent_result
        try:
            return bounded_agent_result(impact(allowed_project(project),paths))
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def audit_page(project: str = ".", offset: int = 0, limit: int = 25, max_bytes: int = 16000, expected_snapshot: str | None = None, severity: str | None = None) -> dict[str, Any]:
        """Return a byte-bounded page of fixed finding facts; subsequent pages require the prior snapshot."""
        from .insights import findings_page
        try:
            return findings_page(allowed_project(project),offset,limit,max_bytes,expected_snapshot,severity)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def inventory_dependencies(project: str = ".") -> dict[str, Any]:
        """Return bounded declared dependency identities; no network or vulnerability lookup."""
        from .evidence import dependencies
        from .insights import bounded_agent_result
        try:
            return bounded_agent_result(dependencies(allowed_project(project)))
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def verify_candidate_snapshots(before_project: str, after_project: str, project_id: str) -> dict[str, Any]:
        """Compare two distinct approved local source snapshots; never applies patches, builds or releases."""
        from .insights import verify_candidate, bounded_agent_result
        try:
            return bounded_agent_result(verify_candidate(allowed_project(before_project),allowed_project(after_project),project_id))
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def compare_dependency_snapshots(before_project: str, after_project: str) -> dict[str, Any]:
        """Compare exact declared dependency versions in approved local snapshots; no network."""
        from .evidence import dependency_changes
        from .insights import bounded_agent_result
        try:
            return bounded_agent_result(dependency_changes(allowed_project(before_project),allowed_project(after_project)))
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    @server.tool(structured_output=True, annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def review_project_health(project: str = ".", profile: str = "generic") -> dict[str, Any]:
        """Summarize observed source review, declared dependencies and recommended checks."""
        from .insights import project_health
        try:
            return project_health(allowed_project(project),profile)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,MemoryError):
            return {"schema_version":"1","kind":"error","complete":False,"release_eligible":False,"incomplete_reasons":{"invalid_input":1}}

    return server


def main():
    build_server().run(transport="stdio")


if __name__ == "__main__":
    main()
