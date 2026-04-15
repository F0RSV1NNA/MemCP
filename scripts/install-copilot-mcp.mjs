import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const projectRoot = path.resolve(__dirname, '..');
const memcpServerPath = path.join(projectRoot, 'dist', 'index.js');
const configPath = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(os.homedir(), '.copilot', 'mcp-config.json');

let config = {};

if (fs.existsSync(configPath)) {
  const raw = fs.readFileSync(configPath, 'utf8').trim();
  if (raw.length > 0) {
    try {
      config = JSON.parse(raw);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`[memcp] Failed to parse existing config at "${configPath}": ${message}`);
      process.exit(1);
    }
  }
}

if (!config || typeof config !== 'object' || Array.isArray(config)) {
  console.error(`[memcp] Config root must be a JSON object: "${configPath}"`);
  process.exit(1);
}

if (
  !Object.prototype.hasOwnProperty.call(config, 'mcpServers') ||
  !config.mcpServers ||
  typeof config.mcpServers !== 'object' ||
  Array.isArray(config.mcpServers)
) {
  config.mcpServers = {};
}

config.mcpServers.memcp = {
  type: 'stdio',
  command: 'node',
  args: [memcpServerPath],
  env: {
    MEMCP_WRITE_ENABLED: 'true',
    MEMCP_AUDIT_LOG: 'true',
    MEMCP_MAX_READ_SIZE: '65536',
    MEMCP_MAX_WRITE_SIZE: '4096',
  },
};

fs.mkdirSync(path.dirname(configPath), { recursive: true });
fs.writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, 'utf8');

console.log(`[memcp] MemCP MCP entry written to: ${configPath}`);
console.log(`[memcp] Server path: ${memcpServerPath}`);

if (!fs.existsSync(memcpServerPath)) {
  console.warn('[memcp] Warning: dist\\index.js does not exist yet. Run "npm run build" before starting MemCP.');
}
