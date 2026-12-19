/**
 * The two services the overhead benchmark measures against, in their own
 * process so their work never shares the load generator's event loop: an
 * upstream that answers at once, and the local Decionis double deciding
 * ALLOW for every action. Prints one JSON line with their URLs, then runs
 * until it is killed.
 */
import { createServer } from "node:http";
import process from "node:process";
import { LocalAuthority } from "../../packages/pipeline/dist/testing/Index.js";

const upstream = createServer((request, response) => {
  request.resume();
  request.on("end", () => {
    response.writeHead(request.method === "POST" ? 201 : 200, {
      "content-type": "application/json",
    });
    response.end('{"ok":true}');
  });
});
await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
const authority = new LocalAuthority({ policy: () => "ALLOW" });
await authority.start();
process.stdout.write(
  `${JSON.stringify({ upstream: `http://127.0.0.1:${upstream.address().port}`, authority: authority.baseUrl })}\n`,
);
process.on("SIGTERM", () => {
  upstream.close();
  void authority.stop().then(() => process.exit(0));
});
