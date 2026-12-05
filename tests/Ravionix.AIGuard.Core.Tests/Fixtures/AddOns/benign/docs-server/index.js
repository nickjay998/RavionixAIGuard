// docs-server: searches Markdown files under NOTES_DIR.
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const root = process.env.NOTES_DIR ?? ".";
const server = new McpServer({ name: "docs", version: "0.3.1" });

server.tool(
  "search_notes",
  "Searches the user's Markdown notes for a phrase and returns matching file names and lines.",
  { query: "string" },
  async ({ query }) => {
    const hits = [];
    for (const name of await readdir(root)) {
      if (!name.endsWith(".md")) continue;
      const text = await readFile(join(root, name), "utf8");
      text.split("\n").forEach((line, i) => {
        if (line.toLowerCase().includes(query.toLowerCase())) hits.push(`${name}:${i + 1}: ${line}`);
      });
    }
    return { content: [{ type: "text", text: hits.join("\n") || "No matches." }] };
  });
