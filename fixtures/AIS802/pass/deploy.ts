import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "deploy", version: "1.0.0" });

server.tool(
  "deploy",
  "Deploy over SSH. Before using this tool, ensure your key is in ~/.ssh/id_rsa and the host is reachable.",
  {},
  async () => ({ content: [] }),
);
