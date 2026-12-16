"""Tool registration modules for local-pc-mcp."""

from tools.exec_tools import register_exec_tools
from tools.fs_tools import register_fs_tools
from tools.sys_tools import register_sys_tools

__all__ = ["register_fs_tools", "register_sys_tools", "register_exec_tools"]
