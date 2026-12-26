"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { nextHit } = require("@mitibox-example/counter");

const port = Number(process.env.PORT || "3000");
const host = "127.0.0.1";
const projectDir = process.env.MITIBOX_PROJECT_DIR || process.cwd();
const dataDir = process.env.MITIBOX_DATA_DIR || "/data";
const homeDir = process.env.HOME || "/home/mitibox";

function readMarker(filePath, fallback) {
  try {
    return fs.readFileSync(filePath, "utf8").trim() || fallback;
  } catch {
    return fallback;
  }
}

const hitsPath = path.join(dataDir, "hits.json");

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    res.end("ok\n");
    return;
  }

  const hits = nextHit(hitsPath);
  const body = {
    instance: readMarker(path.join(projectDir, "instance.txt"), "default"),
    home_marker: readMarker(path.join(homeDir, ".env-marker"), "none"),
    data_note: readMarker(path.join(dataDir, "note.txt"), "none"),
    hits,
    pid: process.pid,
    port,
  };
  res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body) + "\n");
});

server.listen(port, host, () => {
  process.stdout.write(`listening on http://${host}:${port}\n`);
});

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
  });
}
