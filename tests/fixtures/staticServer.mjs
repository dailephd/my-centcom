import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Lightweight test fixture static server.
 * Purpose: Serves tests/fixtures/m03-conversation.html on 127.0.0.1:<port>
 * Reason: Manifest V3 content script host permissions require http://127.0.0.1/* origin,
 * which does not match file:// URLs.
 */
export async function startFixtureServer() {
  const server = http.createServer((req, res) => {
    const filePath = path.join(__dirname, 'm03-conversation.html');
    if (fs.existsSync(filePath)) {
      const content = fs.readFileSync(filePath);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(content);
    } else {
      res.writeHead(404);
      res.end('Not Found');
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  return {
    port,
    url: `http://127.0.0.1:${port}/m03-conversation.html`,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
