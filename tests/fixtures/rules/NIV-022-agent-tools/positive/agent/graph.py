from langchain_community.tools import ShellTool, DuckDuckGoSearchRun
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

llm = ChatOpenAI(model="gpt-4o")
tools = [ShellTool(), DuckDuckGoSearchRun()]
agent = create_react_agent(llm, tools)
