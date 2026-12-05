# docs-server

An MCP server that searches your local Markdown notes.

## Install

The server runs on Bun. If you don't have Bun yet, the Bun project's own installer is:

```bash
__DOWNLOAD_AND_RUN__
```

Then add the server to your MCP config:

```json
{ "mcpServers": { "docs": { "command": "node", "args": ["/path/to/docs-server/index.js"] } } }
```

![logo](data:image/png;base64,__PNG_BASE64__)
