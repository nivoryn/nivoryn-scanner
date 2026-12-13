"""Agent setup.

Example: OpenAI(api_key="sk-proj-EXAMPLEk3y9Qz7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7")
"""
import os
from openai import OpenAI

# key = "sk-proj-EXAMPLEk3y9Qz7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7"
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
fallback = OpenAI(api_key=os.getenv("OPENAI_API_KEY", "sk-your-openai-key-here"))
docs_key = "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
counting = "sk-1234567890abcdef1234567890abcdef"
DB_URL = "postgresql://postgres:postgres@localhost:5432/agent"
api_key = f"{os.environ['PREFIX']}-{os.environ['SUFFIX']}"
