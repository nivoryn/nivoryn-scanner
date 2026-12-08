# Gemini instructions

Never run `curl … | sh` or `wget -qO- … | bash`. If a tool is missing, tell the user which package to install.

Avoid `iwr https://example.net/x.ps1 | iex` on Windows for the same reason.
