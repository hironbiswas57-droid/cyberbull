import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const isWindows = process.platform === "win32";
const npmCommand = isWindows ? (process.env.ComSpec || "cmd.exe") : "npm";
const npmArgs = isWindows ? ["/d", "/s", "/c", "npm run build"] : ["run", "build"];
const build = spawn(npmCommand, npmArgs, { cwd: root, stdio: "inherit", env: { ...process.env, CYBERBULL_API_BASE: "same-origin" } });
build.on("exit", (code) => {
  if (code !== 0) process.exit(code || 1);
  const server = spawn(process.execPath, ["server.mjs"], { cwd: root, stdio: "inherit", env: process.env });
  server.on("exit", (status) => process.exit(status || 0));
});
