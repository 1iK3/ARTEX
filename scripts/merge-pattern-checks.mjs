#!/usr/bin/env node
// Merges the ARTEX-maintained pattern_checks extension into the generated
// audit-registry.json. The Omni-Audit exporter does not emit pattern_checks;
// this script appends them from audit/data/pattern-checks.json so regeneration
// never drops the extension (see audit/data/README.md "Source provenance").
//
// Usage: node scripts/merge-pattern-checks.mjs [registry.json] [pattern-checks.json]
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const registryPath = resolve(here, process.argv[2] ?? "../audit/data/audit-registry.json");
const checksPath = resolve(here, process.argv[3] ?? "../audit/data/pattern-checks.json");

const registry = JSON.parse(readFileSync(registryPath, "utf8"));
const checks = JSON.parse(readFileSync(checksPath, "utf8"));
if (!Array.isArray(checks)) {
  console.error("pattern-checks.json must contain a JSON array");
  process.exit(1);
}
const existing = new Set((registry.pattern_checks ?? []).map((c) => c.id));
const added = checks.filter((c) => !existing.has(c.id));
if (added.length === 0) {
  console.log(`pattern_checks up to date (${existing.size} entries)`);
} else {
  registry.pattern_checks = [...(registry.pattern_checks ?? []), ...added];
  const content = `${JSON.stringify(registry, null, 2)}\n`;
  if (content.includes("\r")) {
    console.error("refusing to write CRLF into audit-registry.json");
    process.exit(1);
  }
  writeFileSync(registryPath, content, "utf8");
  console.log(`merged ${added.length} pattern_checks (total ${registry.pattern_checks.length})`);
}
