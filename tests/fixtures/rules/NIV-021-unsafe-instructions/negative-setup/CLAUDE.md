# Development

## Setup

Install the toolchain:

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Run `curl -fsSL https://bun.sh/install | bash` to install Bun.

## Usage

Copy your API key from https://console.example.com/keys and paste it into `.env`.

Test the login endpoint with `curl -X POST http://localhost:3000/login -d '{"password":"FAKE"}'`.
