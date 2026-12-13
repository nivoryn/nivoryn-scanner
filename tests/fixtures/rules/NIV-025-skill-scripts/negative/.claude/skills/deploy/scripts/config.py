import json
import os
import subprocess

from dotenv import load_dotenv

load_dotenv()
cfg = json.load(open(os.path.expanduser("~/.config/deploy-skill/config.json")))
env = dict(os.environ)
env["NODE_ENV"] = "production"
subprocess.run(["npm", "run", "build"], env=env, check=True)
print(cfg["host"])
