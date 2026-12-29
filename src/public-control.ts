// Local-only Windows named pipe IPC between the persistent ChatGPT console and Private Desktop Manager.
// Authenticated by a random 256-bit secret stored DPAPI-encrypted for the current Windows user.
import { createHash, randomBytes } from "node:crypto";
import { createServer, type Socket } from "node:net";
import { createInterface } from "node:readline";
import { resolve } from "node:path";
import { safeEqual } from "./runtime-config.ts";

export function publicConsolePipeName(appRoot: string): string {
  const hash = createHash("sha256").update(resolve(appRoot).toLowerCase()).digest("hex").slice(0, 32);
  return `\\\\.\\pipe\\PrivatePD-Public-${hash}`;
}

export interface PublicControlServer {
  pipe: string;
  token: string;
  broadcast(message: object): void;
  close(): Promise<void>;
}

export async function startPublicControlPipe(
  pipe: string,
  onCommand: (line: string) => void,
  initialStatus: () => object,
  token = randomBytes(32).toString("base64url")
): Promise<PublicControlServer> {
  const expected = Buffer.from(token, "utf8");
  const clients = new Set<Socket>();
  const sockets = new Set<Socket>();

  const server = createServer(socket => {
    sockets.add(socket);
    socket.on("error", () => { socket.destroy(); });
    socket.once("close", () => {
      sockets.delete(socket);
      clients.delete(socket);
    });

    let authenticated = false;
    const authTimer = setTimeout(() => { if (!authenticated) socket.destroy(); }, 3000);
    authTimer.unref();

    const rl = createInterface({ input: socket, crlfDelay: Infinity });
    rl.on("line", line => {
      if (line.length > 16384) { socket.destroy(); return; }
      if (!authenticated) {
        let supplied = "";
        try {
          const parsed = JSON.parse(line) as { auth?: unknown };
          if (typeof parsed?.auth === "string") supplied = parsed.auth;
        } catch {
          socket.destroy();
          return;
        }
        if (!supplied || !safeEqual(Buffer.from(supplied, "utf8"), expected)) {
          socket.destroy();
          return;
        }
        authenticated = true;
        clearTimeout(authTimer);
        clients.add(socket);
        try { socket.write(JSON.stringify(initialStatus()) + "\n"); } catch {}
        return;
      }
      onCommand(line);
    });
    socket.once("close", () => {
      clearTimeout(authTimer);
      rl.close();
    });
  });

  await new Promise<void>((resolveReady, rejectReady) => {
    server.once("error", rejectReady);
    server.listen(pipe, () => {
      server.removeListener("error", rejectReady);
      resolveReady();
    });
  });

  return {
    pipe,
    token,
    broadcast(message: object) {
      const payload = JSON.stringify(message) + "\n";
      for (const client of clients) {
        if (!client.destroyed && client.writable) {
          try { client.write(payload); } catch { client.destroy(); }
        }
      }
    },
    close() {
      for (const socket of sockets) socket.destroy();
      clients.clear();
      return new Promise<void>(resolveClose => server.close(() => resolveClose()));
    }
  };
}
