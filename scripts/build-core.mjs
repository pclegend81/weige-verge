import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const target = process.argv[2] || "desktop";
const validTargets = new Set(["desktop", "windows", "android", "all"]);

if (!validTargets.has(target)) {
  console.error(`Unsupported build-core target: ${target}`);
  process.exit(1);
}

const isWindows = process.platform === "win32";
const psTarget = target === "desktop" ? "windows" : target;
const shTarget = target === "windows" ? "desktop" : target;

const res = isWindows
  ? spawnSync(
      "powershell",
      ["-ExecutionPolicy", "Bypass", "-File", "scripts/build-core.ps1", "-Target", psTarget],
      { cwd: rootDir, stdio: "inherit" }
    )
  : spawnSync("bash", ["scripts/build-core.sh", shTarget], {
      cwd: rootDir,
      stdio: "inherit",
    });

if (res.error) {
  console.error(res.error);
  process.exit(1);
}
process.exit(res.status ?? 1);
