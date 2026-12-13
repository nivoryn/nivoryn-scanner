from crewai import Agent, Crew, Task

coder = Agent(
    role="Data analyst",
    goal="Answer questions with code",
    backstory="Writes and runs Python.",
    allow_code_execution=True,
    code_execution_mode="unsafe",
)
crew = Crew(agents=[coder], tasks=[Task(description="Analyse sales.csv", agent=coder)])
