# Agent instructions
- Treat findings as review candidates; never claim that a clean result proves security.
- Do not run project code, install untrusted project dependencies, or automatically edit audited files.
- Do not include source excerpts, credentials, raw analyzer messages or external author data in reports.
- Preserve root restrictions, scan budgets and fail-closed incomplete results.
- Do not introduce silent suppressions or switch to a new-only gate without an explicit compatible baseline and operator policy.
- Test positive/negative cases and actual MCP transport for new functionality.
- Import analyzer artifacts only from explicit choices; report provenance limitations.
- Maintain versioned schemas and regression tests.
