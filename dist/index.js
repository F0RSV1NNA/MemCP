#!/usr/bin/env node
/**
 * MemCP — MCP server entry point.
 *
 * Starts the MCP server with the configured transport (stdio by default).
 * All logging goes to stderr because MCP clients read stdout for the protocol.
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.js";
async function main() {
    const transport = process.env.MEMCP_TRANSPORT ?? "stdio";
    if (transport !== "stdio") {
        console.error(`[memcp] Unsupported transport: "${transport}". Only "stdio" is currently supported.`);
        process.exit(1);
    }
    const { server, processManager } = createServer();
    // Graceful shutdown: detach from process and close server
    async function cleanup() {
        console.error("[memcp] Shutting down...");
        try {
            processManager.detach();
        }
        catch {
            // Process may not be attached — ignore
        }
        try {
            await server.close();
        }
        catch {
            // Best-effort
        }
        process.exit(0);
    }
    process.on("SIGINT", cleanup);
    process.on("SIGTERM", cleanup);
    // Global error handlers
    process.on("uncaughtException", (err) => {
        console.error("[memcp] Uncaught exception:", err);
        cleanup();
    });
    process.on("unhandledRejection", (reason) => {
        console.error("[memcp] Unhandled rejection:", reason);
        cleanup();
    });
    // Start the server with stdio transport
    const stdioTransport = new StdioServerTransport();
    await server.connect(stdioTransport);
    console.error(`[memcp] Server started (transport: ${transport}, pid: ${process.pid})`);
    console.error("[memcp] Waiting for MCP client connection...");
}
main().catch((err) => {
    console.error("[memcp] Fatal startup error:", err);
    process.exit(1);
});
//# sourceMappingURL=index.js.map