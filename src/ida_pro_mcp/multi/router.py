"""Dispatch interception for multi-instance IDA proxy.

Wraps the existing dispatch_proxy in server.py to add:
- Prefixed tool routing (<alias>__<toolname>)
- Tools/list augmentation with prefixed tools from each instance
"""

import json
from typing import Any

from .manager import MultiInstanceManager

# References set by install_multi_dispatch()
_manager: MultiInstanceManager | None = None
_dispatch_proxy: Any = None          # dispatch_proxy from server.py
_dispatch_mcp_original: Any = None   # original MCP dispatch (pre-patch)
_proxy_to_instance_fn: Any = None
_get_session_key: Any = None
_mcp_server: Any = None

# Tool name prefixes that indicate cross-instance (local) tools
CROSS_TOOL_PREFIXES = ("multi_",)


def _is_cross_tool(tool_name: str) -> bool:
    """Check if a tool name belongs to a cross-instance (locally handled) tool."""
    return tool_name.startswith(CROSS_TOOL_PREFIXES)


def _resolve_request_target(request: dict) -> tuple[str, int, str] | None:
    """Check if a tools/call request targets a multi-instance prefixed tool.

    Returns (host, port, stripped_tool_name) if matched, else None.
    """
    params = request.get("params", {})
    tool_name = params.get("name", "")
    session_key = _get_session_key() or "default"
    return _manager.get_target(session_key, tool_name)


def install_multi_dispatch(
    manager: MultiInstanceManager,
    dispatch_proxy_fn: Any,
    dispatch_mcp_original_fn: Any,
    proxy_to_instance_fn: Any,
    get_session_key_fn: Any,
    mcp_server: Any,
) -> None:
    """Patch the dispatch chain to support multi-instance routing.

    The dispatch chain becomes:
    1. _dispatch_intercept (aliased tools, cross-instance tools)
    2. dispatch_proxy (single-instance + LOCAL_TOOLS)
    3. dispatch_mcp_original (original MCP dispatch for local tools)
    """
    global _manager, _dispatch_proxy, _dispatch_mcp_original
    global _proxy_to_instance_fn, _get_session_key, _mcp_server

    _manager = manager
    _dispatch_proxy = dispatch_proxy_fn
    _dispatch_mcp_original = dispatch_mcp_original_fn
    _proxy_to_instance_fn = proxy_to_instance_fn
    _get_session_key = get_session_key_fn
    _mcp_server = mcp_server

    # Patch the MCP server's dispatch with our interceptor
    mcp_server.registry.dispatch = _dispatch_intercept


def _dispatch_intercept(request: dict | str | bytes | bytearray) -> Any:
    """Intercept dispatch for multi-instance routing.

    - tools/call for multi_*: handle locally via original MCP dispatch
    - tools/call with <alias>__ prefix: route to specific instance
    - tools/list: augment with prefixed tools from each multi instance
    - all other methods: pass through to dispatch_proxy
    """
    if not isinstance(request, dict):
        request_obj: dict = json.loads(request)  # type: ignore[arg-type]
    else:
        request_obj = request

    method = request_obj.get("method", "")

    # tools/call routing
    if method == "tools/call":
        params = request_obj.get("params", {})
        tool_name = params.get("name", "")

        # Cross-instance tools: handle locally via original MCP dispatch
        if _is_cross_tool(tool_name):
            return _dispatch_mcp_original(request_obj)

        # Check for <alias>__<toolname> prefix routing
        target = _resolve_request_target(request_obj)
        if target is not None:
            host, port, stripped_name = target
            modified = dict(request_obj)
            modified["params"] = dict(params)
            modified["params"]["name"] = stripped_name
            try:
                return _proxy_to_instance_fn(host, port, modified)
            except Exception as e:
                import traceback
                request_id = request_obj.get("id")
                if request_id is None:
                    return None
                return {
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32000,
                        "message": (
                            f"Failed to route '{stripped_name}' to {host}:{port}: {e}\n"
                            f"{traceback.format_exc()}"
                        ),
                        "data": str(e),
                    },
                    "id": request_id,
                }

    # tools/list: augment with prefixed tools from multi instances
    if method == "tools/list":
        original_result = _dispatch_proxy(request_obj)

        session_key = _get_session_key() or "default"
        if not _manager.is_active(session_key):
            return original_result

        try:
            prefixed_tools = _fetch_prefixed_tools(session_key)
        except Exception:
            prefixed_tools = []

        if original_result and "result" in original_result:
            existing = original_result["result"].get("tools", [])
            original_result["result"]["tools"] = prefixed_tools + existing

        return original_result

    # All other methods: pass through to dispatch_proxy
    return _dispatch_proxy(request_obj)


def _fetch_prefixed_tools(session_key: str) -> list[dict]:
    """Fetch tools from all multi instances in parallel, prefix each with alias__."""
    import http.client
    from concurrent.futures import ThreadPoolExecutor, as_completed

    state = _manager.get_state(session_key)
    if not state or not state["aliases"]:
        return []

    proxy_request = json.dumps({
        "jsonrpc": "2.0",
        "method": "tools/list",
        "id": 1,
        "params": {},
    })

    def _fetch_one(alias: str, host: str, port: int) -> list[dict]:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request(
                "POST", "/mcp",
                proxy_request.encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            if response.status != 200:
                return []
            raw = response.read().decode("utf-8")
            result = json.loads(raw)
            tools = result.get("result", {}).get("tools", [])
            prefixed = []
            for tool in tools:
                t = dict(tool)
                t["name"] = f"{alias}__{tool['name']}"
                t["description"] = f"[{alias}] {tool.get('description', '')}"
                prefixed.append(t)
            return prefixed
        except Exception:
            return []
        finally:
            conn.close()

    all_prefixed: list[dict] = []
    aliases = list(state["aliases"].items())
    if not aliases:
        return []

    # Parallel fetch from all instances (fast as the slowest, not the sum)
    with ThreadPoolExecutor(max_workers=len(aliases)) as executor:
        futures = {
            executor.submit(_fetch_one, alias, host, port): alias
            for alias, (host, port, _label) in aliases
        }
        for future in as_completed(futures):
            try:
                all_prefixed.extend(future.result())
            except Exception:
                continue

    return all_prefixed
