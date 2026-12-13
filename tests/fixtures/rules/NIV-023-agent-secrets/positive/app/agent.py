from openai import OpenAI

client = OpenAI(api_key="sk-proj-EXAMPLEk3y9Qz7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7")


def answer(q: str) -> str:
    r = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": q}])
    return r.choices[0].message.content
