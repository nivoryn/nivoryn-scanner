from autogen_agentchat.agents import CodeExecutorAgent
from autogen_ext.code_executors.docker import DockerCommandLineCodeExecutor

executor = CodeExecutorAgent("runner", code_executor=DockerCommandLineCodeExecutor(work_dir="work"))
