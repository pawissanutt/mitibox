"use strict";

const net = require("node:net");
const fs = require("node:fs");
const path = require("node:path");

const port = Number(process.env.HALFCLOSE_PORT || "3001");
const host = "127.0.0.1";
const projectDir = process.env.MITIBOX_PROJECT_DIR || process.cwd();

function getInstanceName() {
  try {
    return fs.readFileSync(path.join(projectDir, "instance.txt"), "utf8").trim() || "default";
  } catch {
    return "default";
  }
}

const server = net.createServer({ allowHalfOpen: true }, (socket) => {
  const chunks = [];
  socket.on("data", (chunk) => {
    chunks.push(chunk);
  });
  socket.on("end", () => {
    const payload = Buffer.concat(chunks);
    const instance = getInstanceName();
    socket.end(`HALFCLOSE_OK:${instance}:${payload.length}:${payload.toString("utf8")}\n`);
  });
  socket.on("error", () => {
    socket.destroy();
  });
});

server.listen(port, host, () => {
  process.stdout.write(`halfclose listening on ${host}:${port}\n`);
});

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
  });
}
