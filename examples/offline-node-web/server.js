"use strict";

const crypto = require("node:crypto");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { nextHit } = require("@mitibox-example/counter");

const port = Number(process.env.PORT || "3000");
const host = "127.0.0.1";
const projectDir = process.env.MITIBOX_PROJECT_DIR || process.cwd();
const dataDir = process.env.MITIBOX_DATA_DIR || "/data";
const homeDir = process.env.HOME || "/home/mitibox";
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function readMarker(filePath, fallback) {
  try {
    return fs.readFileSync(filePath, "utf8").trim() || fallback;
  } catch {
    return fallback;
  }
}

function getInstanceName() {
  return readMarker(path.join(projectDir, "instance.txt"), "default");
}

function encodeWsFrame(opcode, payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  let header;
  if (buf.length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = buf.length;
  } else if (buf.length <= 0xffff) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(buf.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(buf.length), 2);
  }
  return Buffer.concat([header, buf]);
}

function tryParseWsFrame(buffer) {
  if (buffer.length < 2) return null;
  const opcode = buffer[0] & 0x0f;
  const masked = (buffer[1] & 0x80) !== 0;
  let len = buffer[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buffer.length < offset + 2) return null;
    len = buffer.readUInt16BE(offset);
    offset += 2;
  } else if (len === 127) {
    if (buffer.length < offset + 8) return null;
    const bigLen = buffer.readBigUInt64BE(offset);
    if (bigLen > BigInt(16 * 1024 * 1024)) {
      throw new Error("websocket frame too large");
    }
    len = Number(bigLen);
    offset += 8;
  }
  let maskKey = null;
  if (masked) {
    if (buffer.length < offset + 4) return null;
    maskKey = buffer.subarray(offset, offset + 4);
    offset += 4;
  }
  if (buffer.length < offset + len) return null;
  const payload = Buffer.from(buffer.subarray(offset, offset + len));
  if (maskKey) {
    for (let i = 0; i < payload.length; i++) {
      payload[i] ^= maskKey[i & 3];
    }
  }
  return { opcode, payload, consumed: offset + len };
}

const hitsPath = path.join(dataDir, "hits.json");

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    res.end("ok\n");
    return;
  }

  if (req.method === "POST" && req.url === "/echo") {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = {
        instance: getInstanceName(),
        port,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(body) + "\n");
    });
    return;
  }

  const hits = nextHit(hitsPath);
  const body = {
    instance: getInstanceName(),
    home_marker: readMarker(path.join(homeDir, ".env-marker"), "none"),
    data_note: readMarker(path.join(dataDir, "note.txt"), "none"),
    hits,
    pid: process.pid,
    port,
  };
  res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body) + "\n");
});

server.on("upgrade", (req, socket, head) => {
  if (req.url !== "/ws") {
    socket.end("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
    return;
  }
  const key = req.headers["sec-websocket-key"];
  if (!key || typeof key !== "string") {
    socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    return;
  }
  const accept = crypto
    .createHash("sha1")
    .update(key + WS_GUID)
    .digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n` +
      "\r\n"
  );

  let buf = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
  const instance = getInstanceName();

  function drain() {
    while (true) {
      let frame;
      try {
        frame = tryParseWsFrame(buf);
      } catch {
        socket.destroy();
        return;
      }
      if (!frame) return;
      buf = buf.subarray(frame.consumed);
      if (frame.opcode === 0x1) {
        socket.write(encodeWsFrame(0x1, `echo:${instance}:${frame.payload.toString("utf8")}`));
      } else if (frame.opcode === 0x2) {
        const prefix = Buffer.from(`${instance}:`);
        socket.write(encodeWsFrame(0x2, Buffer.concat([prefix, frame.payload])));
      } else if (frame.opcode === 0x9) {
        socket.write(encodeWsFrame(0xa, frame.payload));
      } else if (frame.opcode === 0x8) {
        socket.write(encodeWsFrame(0x8, frame.payload));
        socket.end();
        return;
      }
    }
  }

  drain();
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    drain();
  });
  socket.on("error", () => socket.destroy());
});

server.listen(port, host, () => {
  process.stdout.write(`listening on http://${host}:${port}\n`);
});

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
  });
}
