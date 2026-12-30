# MCPGuard — MCP / AI Tool Security Scanner
Static scanner for Model Context Protocol (MCP) and AI agent tool definitions. Detects prompt injection, secret exfiltration, shell execution, destructive actions, network egress, broad filesystem access and excessive parameters, then scores the manifest A–F.
## Run
`python3 mcpguard.py manifest.json` or open `index.html` for the live demo.
## Tests
`python3 -m pytest tests -q`
Built by Shreyas A Shetty — AI + cybersecurity.
