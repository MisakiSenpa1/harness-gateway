# Candidate B sealed loopback wiring

This reference is for the **new isolated Candidate B process only**.  It does
not modify the ordinary Gateway composition or the Coding Tools MCP service.
Place `candidate_loopback_backend.py` on that candidate process's import path
beside the materialized Gateway source, then compose the adapter exactly once:

```python
from candidate_loopback_backend import (
    candidate_manifest_client_factory,
    install_candidate_loopback_route,
)
from harness_gateway.server import create_gateway_app
from harness_gateway.tools.coding_tools_adapter import CodingToolsAdapter

# Candidate-process lifetime only.  Do not call the returned restorer while
# that isolated Candidate B process is serving requests.
_candidate_loopback_restore = install_candidate_loopback_route()

def candidate_adapter_factory(_task):
    # This replaces the base Runtime adapter factory.  Do not delegate to or
    # retain the default factory, which constructs the public DNS/TLS client.
    return CodingToolsAdapter(
        workspace_root_sha256=WORKSPACE_ROOT_SHA256,
        policy=CATALOG_POLICY,
        catalog_lock=OBSERVED_CTM_CATALOG_LOCK,
        client_factory=candidate_manifest_client_factory,
        enable_e4_apply_patch=True,
        enable_e4_session_tools=True,
    )

app = create_gateway_app(
    ...,
    adapter_factory=candidate_adapter_factory,
    enable_e4=True,
)
```

Launch the separate CTM Harness Backend Mode listener with its immutable
`--workspace` equal to the handoff worktree before starting this candidate.
The listener is fixed at `http://127.0.0.1:28668/mcp`; it is not a DNS, proxy,
TLS, redirect, or public-Coding-Tools route.  The manifest-bound factory keeps
the public zero-argument `coding_git_status` projection by sending the only
backend form `git_status({"path": "."})`.  It rejects all mutable
`set_default_cwd` calls.

The candidate launcher must not pass a bearer provider, resolver, generic HTTP
backend, or a base Runtime adapter factory along with
`candidate_manifest_client_factory`; the sealed factory owns each transport
seam.  The ordinary Gateway and direct Coding Tools MCP rescue process remain
unmodified.
