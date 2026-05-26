"""Multi-instance IDA proxy.

Provides simultaneous access to multiple IDA Pro instances through a single
MCP server, enabling cross-binary analysis, symbol porting, and binary diffing.
"""

from .manager import MultiInstanceManager
from .router import install_multi_dispatch
from .tools import register_cross_instance_tools

__all__ = [
    "MultiInstanceManager",
    "install_multi_dispatch",
    "register_cross_instance_tools",
]
