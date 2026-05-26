"""Cross-instance MCP tools for multi-IDA analysis.

These tools are registered on the MCP proxy server and allow Claude Code
to simultaneously analyze two binaries (e.g., a symbolicated version and
an unsymbolicated version of the same program).
"""

from typing import Annotated, Any

from .manager import MultiInstanceManager
from .models import DiffResult, MatchResult, NewOrChangedResult, PortResult, SelectResult


# These are set by register_cross_instance_tools() at import time
_manager: MultiInstanceManager | None = None
_proxy_to_instance: Any = None
_call_ida_tool: Any = None
_get_session_key: Any = None


def _convert_ida_sig_to_pattern(sig: str) -> str:
    """Convert IDA signature format to find_bytes pattern.

    IDA format:  "48 89 5C 24 ? 48 8B 05 ? ? ? ?"
    find_bytes:  "48 89 5C 24 ?? 48 8B 05 ?? ?? ?? ??"
    """
    return " ".join(
        "??" if b == "?" else b for b in sig.split()
    )


def _resolve_session() -> str:
    """Get current MCP session key."""
    return _get_session_key() or "default"


def _make_sig_for_function(
    host: str, port: int, addrs: list[str], fmt: str = "ida"
) -> list[dict]:
    """Create signatures for functions on a remote instance."""
    return _call_ida_tool(
        host, port, "make_signature_for_function",
        {"addrs": addrs, "format": fmt},
    )


def _make_sig(host: str, port: int, addrs: list[str], fmt: str = "ida") -> list[dict]:
    """Create signatures for addresses on a remote instance."""
    return _call_ida_tool(
        host, port, "make_signature",
        {"addrs": addrs, "format": fmt},
    )


def _search_pattern(
    host: str, port: int, pattern: str
) -> list[str]:
    """Search a byte pattern on a remote instance. Returns list of addresses."""
    result = _call_ida_tool(
        host, port, "find_bytes",
        {"patterns": [pattern], "limit": 10},
    )
    if result and isinstance(result, list) and len(result) > 0:
        return result[0].get("matches", [])
    return []


def _list_all_funcs(host: str, port: int) -> list[dict]:
    """Get all functions from a remote instance through pagination."""
    all_funcs: list[dict] = []
    offset = 0
    page_size = 500
    while True:
        page = _call_ida_tool(
            host, port, "list_funcs",
            {"queries": [{"offset": offset, "count": page_size}]},
        )
        if not page or not isinstance(page, list) or len(page) == 0:
            break
        items = page[0].get("items", [])
        if not items:
            break
        all_funcs.extend(items)
        if len(items) < page_size:
            break
        offset += page_size
    return all_funcs


# ============================================================================
# MCP Tools
# ============================================================================


def _register_tools(mcp, manager, proxy_fn, call_fn, session_fn):
    """Register cross-instance tools on the MCP server."""
    global _manager, _proxy_to_instance, _call_ida_tool, _get_session_key
    _manager = manager
    _proxy_to_instance = proxy_fn
    _call_ida_tool = call_fn
    _get_session_key = session_fn

    @mcp.tool
    def multi_select(
        aliases: Annotated[
            list[dict],
            "List of {alias, host, port, label}. "
            "Example: [{\"alias\":\"sym\",\"host\":\"127.0.0.1\",\"port\":13337,\"label\":\"With symbols\"}, "
            "{\"alias\":\"nosym\",\"host\":\"127.0.0.1\",\"port\":13338,\"label\":\"No symbols\"}]",
        ],
        primary: Annotated[
            str | None,
            "Alias for unprefixed tool calls. Default: first alias in list.",
        ] = None,
    ) -> SelectResult:
        """Enter multi-instance mode: connect to multiple IDA instances.

        After this call, all IDA tools become available with instance prefixes
        (e.g., ``sym__decompile``, ``nosym__decompile``).
        Unprefixed tool names route to the primary instance.
        """
        session = _resolve_session()

        if not aliases:
            return SelectResult(
                success=False,
                instances=[],
                message="No instances provided",
            )

        for cfg in aliases:
            alias = cfg.get("alias", "")
            host = cfg.get("host", "127.0.0.1")
            port = cfg.get("port", 0)
            label = cfg.get("label", alias)
            if not alias or port == 0:
                return SelectResult(
                    success=False,
                    instances=[],
                    message=f"Invalid config: alias={alias!r}, port={port}",
                )
            _manager.add_instance(session, alias, host, port, label)

        if primary is None:
            primary = aliases[0]["alias"]
        _manager.set_primary(session, primary)
        _manager.activate(session)

        instances = _manager.get_instances(session)
        return SelectResult(
            success=True,
            instances=instances,
            message=f"Multi-instance mode active with {len(instances)} instances",
        )

    @mcp.tool
    def multi_list_instances() -> list[dict]:
        """List registered multi-instance aliases with reachability."""
        session = _resolve_session()
        return _manager.get_instances(session)

    @mcp.tool
    def multi_match_function(
        source_alias: Annotated[
            str,
            "Alias of the source instance (e.g. 'sym')",
        ],
        target_alias: Annotated[
            str,
            "Alias of the target instance to search in (e.g. 'nosym')",
        ],
        addrs: Annotated[
            list[str] | str,
            "Address(es) or function name(s) to match "
            "(e.g. 'main', '0x401000', or ['main', 'sub_1000'])",
        ],
    ) -> list[MatchResult]:
        """Match functions between instances using byte-level signatures.

        Creates a unique byte signature for each function in the source instance
        and searches for it in the target instance. Returns matched addresses.
        """
        session = _resolve_session()
        state = _manager.get_state(session)
        if state is None:
            return [MatchResult(query="", error="Multi-instance mode not active")]

        aliases_map = state["aliases"]
        if source_alias not in aliases_map:
            return [MatchResult(query="", error=f"Unknown source alias: {source_alias}")]
        if target_alias not in aliases_map:
            return [MatchResult(query="", error=f"Unknown target alias: {target_alias}")]

        src_host, src_port, _ = aliases_map[source_alias]
        tgt_host, tgt_port, _ = aliases_map[target_alias]

        if isinstance(addrs, str):
            addrs = [addrs]

        # Step 1: Create function signatures in source
        sig_results = _make_sig_for_function(src_host, src_port, addrs)

        # Step 2: For each successful signature, search in target
        results: list[MatchResult] = []
        for sr in sig_results:
            query = sr.get("query", "")
            sig = sr.get("signature")
            if sr.get("error") or not sig:
                results.append(MatchResult(
                    query=query,
                    source_addr=sr.get("addr", ""),
                    source_name=sr.get("name"),
                    target_addr=None,
                    match_count=0,
                    confidence="none",
                    error=sr.get("error", "No signature generated"),
                ))
                continue

            pattern = _convert_ida_sig_to_pattern(sig)
            try:
                matches = _search_pattern(tgt_host, tgt_port, pattern)
            except Exception as e:
                results.append(MatchResult(
                    query=query,
                    source_addr=sr.get("addr", ""),
                    source_name=sr.get("name"),
                    signature=sig,
                    match_count=0,
                    confidence="none",
                    error=str(e),
                ))
                continue

            match_count = len(matches)
            if match_count == 1:
                confidence = "exact_signature"
            elif match_count > 1:
                confidence = "xref_signature"
            else:
                confidence = "none"

            results.append(MatchResult(
                query=query,
                source_addr=sr.get("addr", ""),
                source_name=sr.get("name"),
                target_addr=matches[0] if matches else None,
                signature=sig,
                match_count=match_count,
                confidence=confidence,
            ))

        return results

    @mcp.tool
    def multi_port_names(
        source_alias: Annotated[
            str,
            "Alias of the source instance with known names (e.g. 'sym')",
        ],
        target_alias: Annotated[
            str,
            "Alias of the target instance to apply names to (e.g. 'nosym')",
        ],
        addrs: Annotated[
            list[str] | str | None,
            "Specific addresses/names to port. If None, ports all named functions.",
        ] = None,
        dry_run: Annotated[
            bool,
            "Preview without applying names. Set false to actually rename.",
        ] = True,
    ) -> list[PortResult]:
        """Port function names from a symbolicated binary to an unsymbolicated one.

        Matches functions by byte-level signatures and copies names from source
        to target. Defaults to dry-run mode for safety.
        """
        session = _resolve_session()
        state = _manager.get_state(session)
        if state is None:
            return [PortResult(source_name="", error="Multi-instance mode not active")]

        aliases_map = state["aliases"]
        if source_alias not in aliases_map:
            return [PortResult(source_name="", error=f"Unknown source alias: {source_alias}")]
        if target_alias not in aliases_map:
            return [PortResult(source_name="", error=f"Unknown target alias: {target_alias}")]

        src_host, src_port, _ = aliases_map[source_alias]
        tgt_host, tgt_port, _ = aliases_map[target_alias]

        # Get functions to port from source
        if addrs is not None:
            if isinstance(addrs, str):
                addrs = [addrs]
            source_addrs = addrs
        else:
            all_funcs = _list_all_funcs(src_host, src_port)
            # Filter to functions with non-auto names
            source_addrs = [
                f["addr"] for f in all_funcs
                if f.get("name") and not f.get("name", "").startswith("sub_")
            ]

        if not source_addrs:
            return [PortResult(source_name="", error="No named functions to port")]

        # Create signatures for all source functions
        sig_results = _make_sig_for_function(src_host, src_port, source_addrs)

        # Match and optionally port
        results: list[PortResult] = []
        rename_funcs: list[dict] = []

        for sr in sig_results:
            source_name = sr.get("name", "")
            source_addr = sr.get("addr", "")
            sig = sr.get("signature")

            if sr.get("error") or not sig:
                results.append(PortResult(
                    source_name=source_name,
                    source_addr=source_addr,
                    target_addr=None,
                    ported=False,
                    confidence="none",
                    error=sr.get("error", "No signature"),
                ))
                continue

            pattern = _convert_ida_sig_to_pattern(sig)
            try:
                matches = _search_pattern(tgt_host, tgt_port, pattern)
            except Exception as e:
                results.append(PortResult(
                    source_name=source_name,
                    source_addr=source_addr,
                    target_addr=None,
                    ported=False,
                    confidence="none",
                    error=str(e),
                ))
                continue

            if len(matches) == 1:
                target_addr = matches[0]
                if not dry_run:
                    rename_funcs.append({
                        "addr": target_addr,
                        "name": source_name,
                    })
                results.append(PortResult(
                    source_name=source_name,
                    source_addr=source_addr,
                    target_addr=target_addr,
                    ported=not dry_run,
                    confidence="exact_signature",
                ))
            else:
                results.append(PortResult(
                    source_name=source_name,
                    source_addr=source_addr,
                    target_addr=matches[0] if matches else None,
                    ported=False,
                    confidence="none" if not matches else "xref_signature",
                ))

        # Batch rename on target
        if rename_funcs:
            try:
                _call_ida_tool(
                    tgt_host, tgt_port, "rename",
                    {"batch": {"func": rename_funcs}},
                )
            except Exception as e:
                for r in results:
                    if r.get("ported"):
                        r["ported"] = False
                        r["error"] = f"Rename failed: {e}"

        return results

    @mcp.tool
    def multi_diff_function(
        addr_a: Annotated[
            str,
            "Address or function name in the first instance "
            "(e.g. 'main' or '0x401000')",
        ],
        addr_b: Annotated[
            str,
            "Address or function name in the second instance "
            "(e.g. '0x401000')",
        ],
        alias_a: Annotated[str, "First instance alias (e.g. 'sym')"],
        alias_b: Annotated[str, "Second instance alias (e.g. 'nosym')"],
    ) -> DiffResult:
        """Side-by-side decompilation diff between two instances.

        Decompiles the same logical function in both instances and returns
        both results for direct comparison.
        """
        session = _resolve_session()
        state = _manager.get_state(session)
        if state is None:
            return DiffResult(
                addr_a=addr_a, addr_b=addr_b,
                alias_a=alias_a, alias_b=alias_b,
                name_a=None, name_b=None,
                decomp_a=None, decomp_b=None,
                match_confidence="none",
            )

        aliases_map = state["aliases"]
        if alias_a not in aliases_map or alias_b not in aliases_map:
            return DiffResult(
                addr_a=addr_a, addr_b=addr_b,
                alias_a=alias_a, alias_b=alias_b,
                name_a=None, name_b=None,
                decomp_a=None, decomp_b=None,
                match_confidence="none",
            )

        host_a, port_a, _ = aliases_map[alias_a]
        host_b, port_b, _ = aliases_map[alias_b]

        try:
            dec_a = _call_ida_tool(host_a, port_a, "decompile", {"addr": addr_a})
        except Exception:
            dec_a = None
        try:
            dec_b = _call_ida_tool(host_b, port_b, "decompile", {"addr": addr_b})
        except Exception:
            dec_b = None

        name_a = dec_a.get("addr") if dec_a else None
        name_b = dec_b.get("addr") if dec_b else None
        code_a = dec_a.get("code") if dec_a else None
        code_b = dec_b.get("code") if dec_b else None

        # Determine confidence by trying a signature match
        confidence = "none"
        try:
            if dec_a:
                sig_results = _make_sig(host_a, port_a, [addr_a])
                if sig_results and sig_results[0].get("signature"):
                    pattern = _convert_ida_sig_to_pattern(sig_results[0]["signature"])
                    matches = _search_pattern(host_b, port_b, pattern)
                    if len(matches) == 1:
                        confidence = "exact_signature"
                    elif len(matches) > 1:
                        confidence = "xref_signature"
        except Exception:
            pass

        return DiffResult(
            addr_a=addr_a,
            addr_b=addr_b,
            alias_a=alias_a,
            alias_b=alias_b,
            name_a=name_a,
            name_b=name_b,
            decomp_a=code_a,
            decomp_b=code_b,
            match_confidence=confidence,
        )

    @mcp.tool
    def multi_find_new_or_changed(
        reference_alias: Annotated[
            str,
            "Reference instance alias (older version, e.g. 'sym')",
        ],
        target_alias: Annotated[
            str,
            "Target instance alias (newer version, e.g. 'nosym')",
        ],
        match_all: Annotated[
            bool,
            "Match all functions (may be slow). Default false: samples first 50.",
        ] = False,
    ) -> list[NewOrChangedResult]:
        """Find functions in the target that are new or modified vs. the reference.

        Uses signature matching to identify new/removed/changed functions
        between two versions of a binary. Useful for finding patches.
        """
        session = _resolve_session()
        state = _manager.get_state(session)
        if state is None:
            return [NewOrChangedResult(error="Multi-instance mode not active")]

        aliases_map = state["aliases"]
        if reference_alias not in aliases_map or target_alias not in aliases_map:
            return [NewOrChangedResult(error="Unknown alias")]

        ref_host, ref_port, _ = aliases_map[reference_alias]
        tgt_host, tgt_port, _ = aliases_map[target_alias]

        ref_funcs = _list_all_funcs(ref_host, ref_port)
        tgt_funcs = _list_all_funcs(tgt_host, tgt_port)

        # Sample strategy: match a representative subset
        if not match_all and len(ref_funcs) > 50:
            # Prioritize named functions
            named = [f for f in ref_funcs if f.get("name") and not f["name"].startswith("sub_")]
            unnamed = [f for f in ref_funcs if not f.get("name") or f["name"].startswith("sub_")]
            sample = named[:50] + unnamed[:max(0, 50 - len(named))]
        else:
            sample = ref_funcs

        # Build address set for target functions
        tgt_addrs_set = {f["addr"] for f in tgt_funcs}

        # Create signatures for reference sample
        ref_addrs = [f["addr"] for f in sample]
        sig_results = _make_sig_for_function(ref_host, ref_port, ref_addrs)

        matched_tgt: set[str] = set()
        ref_to_tgt: dict[str, str | None] = {}

        for sr in sig_results:
            addr = sr.get("addr", "")
            sig = sr.get("signature")
            if not sig:
                ref_to_tgt[addr] = None
                continue
            pattern = _convert_ida_sig_to_pattern(sig)
            try:
                matches = _search_pattern(tgt_host, tgt_port, pattern)
                if len(matches) == 1:
                    matched_tgt.add(matches[0])
                    ref_to_tgt[addr] = matches[0]
                else:
                    ref_to_tgt[addr] = None
            except Exception:
                ref_to_tgt[addr] = None

        # Build result: find new/changed in target
        results: list[NewOrChangedResult] = []
        for f in tgt_funcs:
            addr = f["addr"]
            name = f.get("name", "")

            if addr in matched_tgt:
                # Find source match
                source_addr = None
                source_name = None
                for ra, ta in ref_to_tgt.items():
                    if ta == addr:
                        source_addr = ra
                        # Find source name
                        for rf in ref_funcs:
                            if rf["addr"] == ra:
                                source_name = rf.get("name")
                                break
                        break
                results.append(NewOrChangedResult(
                    target_addr=addr,
                    target_name=name,
                    source_addr=source_addr,
                    source_name=source_name,
                    status="matched",
                    signature_match=True,
                ))
            else:
                # Unmatched in target = potentially new or changed
                results.append(NewOrChangedResult(
                    target_addr=addr,
                    target_name=name,
                    status="changed",
                    signature_match=False,
                ))

        return results


def register_cross_instance_tools(mcp, manager, proxy_fn, call_fn, session_fn):
    """Public entry point to register all cross-instance tools.

    Args:
        mcp: McpServer instance
        manager: MultiInstanceManager instance
        proxy_fn: _proxy_to_instance from server module
        call_fn: _call_ida_tool from server module
        session_fn: _get_proxy_session_key from server module
    """
    _register_tools(mcp, manager, proxy_fn, call_fn, session_fn)
