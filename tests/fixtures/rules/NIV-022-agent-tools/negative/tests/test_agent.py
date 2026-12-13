from langchain_community.tools import ShellTool


def test_shell_tool_is_wrapped():
    assert ShellTool() is not None
