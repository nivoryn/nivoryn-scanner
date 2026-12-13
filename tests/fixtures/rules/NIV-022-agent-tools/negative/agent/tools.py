"""Safe tools for the research agent.

Do not use ShellTool() or PythonREPLTool() here: allow_dangerous_code=True is banned.
"""
from langchain_community.tools import DuckDuckGoSearchRun
from langgraph.prebuilt import create_react_agent

# tools = [ShellTool()]  # removed: the agent must not run commands
BANNED = "ShellTool(), permission_mode='bypassPermissions'"


class PythonREPL:  # our own sandbox client, not LangChain's
    pass


def describe():
    return "Never pass allow_dangerous_code=True"


agent = create_react_agent("openai:gpt-4o", [DuckDuckGoSearchRun()])
