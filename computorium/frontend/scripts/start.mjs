import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

const standalone = path.resolve(".next/standalone");
if (!fs.existsSync(path.join(standalone, "server.js"))) throw new Error("Build the frontend before starting it.");
fs.cpSync(path.resolve(".next/static"), path.join(standalone, ".next/static"), { recursive: true });
const index = process.argv.indexOf("--port");
const port = index >= 0 ? process.argv[index + 1] : process.env.PORT || "3000";
const child = spawn(process.execPath, [path.join(standalone, "server.js")], {
  stdio: "inherit",
  env: { ...process.env, PORT: port, HOSTNAME: process.env.COMPUTORIUM_BIND_HOST || "127.0.0.1", NEXT_TELEMETRY_DISABLED: "1" },
});
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => child.kill(signal));
child.on("exit", (code) => { process.exitCode = code ?? 1; });
