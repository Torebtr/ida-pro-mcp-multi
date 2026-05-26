"""Unit tests for MultiInstanceManager (no IDA required)."""

import time
import pytest

from ida_pro_mcp.multi.manager import MultiInstanceManager


class TestMultiInstanceManager:
    def test_add_instance_and_get_target(self):
        mgr = MultiInstanceManager()
        session = "test-session-1"

        mgr.add_instance(session, "ida1", "127.0.0.1", 13337, "Instance 1")
        mgr.add_instance(session, "ida2", "127.0.0.1", 13338, "Instance 2")
        mgr.set_primary(session, "ida1")
        mgr.activate(session)

        # Prefixed routing
        target = mgr.get_target(session, "ida1__decompile")
        assert target is not None
        host, port, name = target
        assert host == "127.0.0.1"
        assert port == 13337
        assert name == "decompile"

        target = mgr.get_target(session, "ida2__list_funcs")
        assert target is not None
        host, port, name = target
        assert host == "127.0.0.1"
        assert port == 13338
        assert name == "list_funcs"

        # Unprefixed routing goes to primary
        target = mgr.get_target(session, "decompile")
        assert target is not None
        host, port, name = target
        assert host == "127.0.0.1"
        assert port == 13337
        assert name == "decompile"

    def test_no_prefix_no_primary(self):
        mgr = MultiInstanceManager()
        session = "test-session-2"

        mgr.add_instance(session, "ida1", "127.0.0.1", 13337, "Instance 1")
        mgr.activate(session)
        # No primary set

        target = mgr.get_target(session, "decompile")
        assert target is None

    def test_not_active_returns_none(self):
        mgr = MultiInstanceManager()
        session = "test-session-3"

        mgr.add_instance(session, "ida1", "127.0.0.1", 13337, "Instance 1")
        # Not activated

        target = mgr.get_target(session, "ida1__decompile")
        assert target is None

    def test_session_isolation(self):
        mgr = MultiInstanceManager()
        s1 = "session-alpha"
        s2 = "session-beta"

        mgr.add_instance(s1, "a", "10.0.0.1", 1001, "Alpha A")
        mgr.add_instance(s2, "b", "10.0.0.2", 1002, "Beta B")
        mgr.set_primary(s1, "a")
        mgr.set_primary(s2, "b")
        mgr.activate(s1)
        mgr.activate(s2)

        # s1 routes to its own instance
        t1 = mgr.get_target(s1, "a__decompile")
        assert t1 is not None
        assert t1[0] == "10.0.0.1"
        assert t1[1] == 1001

        # s1 does not know about "b"
        t1b = mgr.get_target(s1, "b__decompile")
        assert t1b is None

        # s2 routes to its own
        t2 = mgr.get_target(s2, "b__decompile")
        assert t2 is not None
        assert t2[0] == "10.0.0.2"
        assert t2[1] == 1002

    def test_remove_instance(self):
        mgr = MultiInstanceManager()
        session = "test-remove"

        mgr.add_instance(session, "ida1", "127.0.0.1", 13337, "Instance 1")
        mgr.add_instance(session, "ida2", "127.0.0.1", 13338, "Instance 2")
        mgr.activate(session)

        assert mgr.has_alias(session, "ida1")
        mgr.remove_instance(session, "ida1")
        assert not mgr.has_alias(session, "ida1")

        target = mgr.get_target(session, "ida1__decompile")
        assert target is None

    def test_clear_session(self):
        mgr = MultiInstanceManager()
        session = "test-clear"

        mgr.add_instance(session, "ida1", "127.0.0.1", 13337, "Instance 1")
        mgr.activate(session)
        assert mgr.is_active(session)

        mgr.clear_session(session)
        assert not mgr.is_active(session)

    def test_ttl_pruning(self):
        mgr = MultiInstanceManager()

        # Override TTL for fast testing
        import ida_pro_mcp.multi.manager as mod
        old_ttl = mod.SESSION_TTL_SEC
        mod.SESSION_TTL_SEC = 0  # expire immediately

        try:
            session = "test-ttl"
            mgr.add_instance(session, "ida1", "127.0.0.1", 13337, "I1")
            mgr.activate(session)
            assert mgr.is_active(session)

            # Access with a new session key to trigger pruning
            mgr.add_instance("other", "ida2", "127.0.0.1", 13338, "I2")

            # The old session should be pruned since TTL=0
            state = mgr.get_state(session)
            # After pruning, the state is recreated as a fresh inactive state
            assert not state["active"]
        finally:
            mod.SESSION_TTL_SEC = old_ttl
