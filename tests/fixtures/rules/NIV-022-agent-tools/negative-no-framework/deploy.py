import subprocess


def run(cmd):
    # Not agent code: no agent framework is imported.
    return ShellTool(cmd) if False else subprocess.run(cmd, shell=False)
