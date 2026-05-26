"""Per-session multi-instance state manager."""

import threading
import time
from collections import OrderedDict

from .models import InstanceStatus, MultiSessionState

SESSION_TTL_SEC = 24 * 60 * 60
SESSION_MAX_SIZE = 4096


class MultiInstanceManager:
    """Manages multiple named IDA instances per MCP transport session.

    Each session can register aliases (short names) for IDA instances.
    Tool calls prefixed with ``<alias>__`` are routed to that instance.
    Unprefixed tool calls go to the primary instance when in multi mode.
    """

    def __init__(self):
        self._states: OrderedDict[str, MultiSessionState] = OrderedDict()
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # session helpers
    # ------------------------------------------------------------------

    def _prune_locked(self, now: float) -> None:
        if SESSION_TTL_SEC > 0:
            cutoff = now - SESSION_TTL_SEC
            for session_key, last_seen in list(self._last_seen.items()):
                if last_seen < cutoff:
                    self._states.pop(session_key, None)
                    self._last_seen.pop(session_key, None)

        for session_key in list(self._last_seen):
            if session_key not in self._states:
                self._last_seen.pop(session_key, None)

        if SESSION_MAX_SIZE > 0:
            while len(self._states) > SESSION_MAX_SIZE:
                oldest_key, _ = self._states.popitem(last=False)
                self._last_seen.pop(oldest_key, None)

    def _touch_locked(self, session_key: str, now: float) -> None:
        self._states.move_to_end(session_key)
        self._last_seen[session_key] = now

    def _get_or_create_state(self, session_key: str) -> MultiSessionState:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            state = self._states.get(session_key)
            if state is None:
                state = MultiSessionState(
                    aliases={},
                    primary_alias=None,
                    active=False,
                )
                self._states[session_key] = state
                self._last_seen[session_key] = now
            else:
                self._touch_locked(session_key, now)
        return state

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------

    def add_instance(
        self, session_key: str, alias: str, host: str, port: int, label: str
    ) -> None:
        """Register an instance alias for a session."""
        state = self._get_or_create_state(session_key)
        state["aliases"][alias] = (host, port, label)

    def remove_instance(self, session_key: str, alias: str) -> bool:
        """Remove an instance alias. Returns True if it existed."""
        state = self._get_or_create_state(session_key)
        if alias in state["aliases"]:
            del state["aliases"][alias]
            if state["primary_alias"] == alias:
                state["primary_alias"] = None
            return True
        return False

    def set_primary(self, session_key: str, alias: str) -> bool:
        """Set the default instance for unprefixed tool calls."""
        state = self._get_or_create_state(session_key)
        if alias in state["aliases"]:
            state["primary_alias"] = alias
            return True
        return False

    def activate(self, session_key: str) -> None:
        """Enable multi-instance mode for a session."""
        state = self._get_or_create_state(session_key)
        state["active"] = True

    def get_target(
        self, session_key: str, tool_name: str
    ) -> tuple[str, int, str] | None:
        """Resolve a tool name to (host, port, resolved_tool_name).

        Returns None if multi mode is not active for this session
        (caller should fall through to original single-instance dispatch).
        """
        state = self._get_or_create_state(session_key)
        if not state["active"]:
            return None

        # Check for <alias>__<toolname> prefix
        for alias, (host, port, _label) in state["aliases"].items():
            prefix = f"{alias}__"
            if tool_name.startswith(prefix):
                return (host, port, tool_name[len(prefix):])

        # If tool name has __ but no known alias matched, don't route it
        if "__" in tool_name:
            return None

        # Unprefixed tool in multi mode: route to primary
        primary = state["primary_alias"]
        if primary and primary in state["aliases"]:
            host, port, _label = state["aliases"][primary]
            return (host, port, tool_name)

        # Multi mode active but no primary set — don't route
        return None

    def get_state(
        self, session_key: str
    ) -> MultiSessionState | None:
        """Get the multi-instance state for a session."""
        return self._get_or_create_state(session_key)

    def is_active(self, session_key: str) -> bool:
        """Check if multi-instance mode is active."""
        return self._get_or_create_state(session_key)["active"]

    def clear_session(self, session_key: str) -> None:
        """Remove all state for a session."""
        with self._lock:
            self._states.pop(session_key, None)
            self._last_seen.pop(session_key, None)

    def get_instances(self, session_key: str) -> list[InstanceStatus]:
        """List all registered instances with reachability status (probed in parallel)."""
        from concurrent.futures import ThreadPoolExecutor, as_completed
        from ida_pro_mcp.ida_mcp.discovery import probe_instance

        state = self._get_or_create_state(session_key)
        aliases = list(state["aliases"].items())
        if not aliases:
            return []

        def _probe_one(alias, host, port, label, is_primary):
            return InstanceStatus(
                alias=alias,
                host=host,
                port=port,
                label=label,
                reachable=probe_instance(host, port, timeout=0.5),
                primary=is_primary,
            )

        result: list[InstanceStatus] = []
        with ThreadPoolExecutor(max_workers=len(aliases)) as executor:
            futures = {
                executor.submit(_probe_one, alias, host, port, label, alias == state["primary_alias"]): alias
                for alias, (host, port, label) in aliases
            }
            for future in as_completed(futures):
                try:
                    result.append(future.result())
                except Exception:
                    continue

        # Sort by alias for consistent ordering
        result.sort(key=lambda x: x["alias"])
        return result

    def has_alias(self, session_key: str, alias: str) -> bool:
        """Check if an alias is registered for this session."""
        state = self._get_or_create_state(session_key)
        return alias in state["aliases"]
