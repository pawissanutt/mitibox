"use strict";

const fs = require("node:fs");
const path = require("node:path");

function nextHit(stateFile) {
  let current = 0;
  try {
    const parsed = JSON.parse(fs.readFileSync(stateFile, "utf8"));
    if (typeof parsed.hits === "number" && Number.isFinite(parsed.hits)) {
      current = parsed.hits;
    }
  } catch {
    current = 0;
  }
  const updated = current + 1;
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  const tmp = `${stateFile}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify({ hits: updated }) + "\n", "utf8");
  fs.renameSync(tmp, stateFile);
  return updated;
}

module.exports = { nextHit };
