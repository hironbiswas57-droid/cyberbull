import { cp, mkdir, readdir, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sourceSite = path.join(repositoryRoot, "site");
const sourceBundles = path.join(repositoryRoot, "integration-zips");
const sourceWindowsConnector = path.join(repositoryRoot, "connectors", "windows", "Invoke-CyberbullDefenderQuickScan.ps1");
const outputRoot = path.join(repositoryRoot, "dist");
const outputBundles = path.join(outputRoot, "integrations");

await rm(outputRoot, { recursive: true, force: true });
await mkdir(outputRoot, { recursive: true });
await cp(sourceSite, outputRoot, { recursive: true });
await cp(path.join(repositoryRoot, "node_modules", "three", "LICENSE"), path.join(outputRoot, "THREE-LICENSE.txt"));
await mkdir(path.join(outputRoot, "downloads"), { recursive: true });
await cp(sourceWindowsConnector, path.join(outputRoot, "downloads", "Invoke-CyberbullDefenderQuickScan.ps1"));
const apiBase = process.env.CYBERBULL_API_BASE || "";
await writeFile(path.join(outputRoot, "runtime-config.js"), `window.CYBERBULL_CONFIG = { apiBase: ${JSON.stringify(apiBase)} };\n`, "utf8");
await mkdir(outputBundles, { recursive: true });

async function listZipFiles(directory, prefix = "") {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const relativePath = path.posix.join(prefix, entry.name);
    const absolutePath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...await listZipFiles(absolutePath, relativePath));
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith(".zip")) {
      files.push(relativePath);
    }
  }
  return files;
}

const zipPaths = await listZipFiles(sourceBundles);
const packages = [];
for (const relativePath of zipPaths.sort()) {
  const source = path.join(sourceBundles, ...relativePath.split("/"));
  const destination = path.join(outputBundles, ...relativePath.split("/"));
  await mkdir(path.dirname(destination), { recursive: true });
  await cp(source, destination);
  packages.push({
    name: path.posix.basename(relativePath),
    path: relativePath,
    url: `/integrations/${relativePath.split("/").map(encodeURIComponent).join("/")}`,
    sizeBytes: (await stat(source)).size,
  });
}

await writeFile(path.join(outputBundles, "index.json"), `${JSON.stringify(packages, null, 2)}\n`, "utf8");
console.log(`Built static site with ${packages.length} integration ZIP(s).`);
