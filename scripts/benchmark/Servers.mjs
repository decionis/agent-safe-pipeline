/**
 * The two services the overhead benchmark measures against, in their own
 * process so their work never shares the load generator's event loop: an
 * upstream that answers at once, and the local Decionis double deciding
 * ALLOW for every action but REFUND_ACTION, which it blocks. Prints one JSON
 * line with their URLs, then runs until it is killed.
 */
import { createServer } from "node:http";
import process from "node:process";
import { LocalAuthority } from "../../packages/pipeline/dist/testing/Index.js";

/** The one action the double refuses, so the benchmark can price a refusal. */
const REFUND_ACTION = "refund.create";

/** How many refused writes reached the upstream; the benchmark fails if it is not zero. */
let refundArrivals = 0;

const upstream = createServer((request, response) => {
  if (request.method === "POST" && request.url === "/refunds") refundArrivals += 1;
  request.resume();
  request.on("end", () => {
    if (request.url === "/__stats") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ refund_arrivals: refundArrivals }));
      return;
    }
    response.writeHead(request.method === "POST" ? 201 : 200, {
      "content-type": "application/json",
    });
    response.end('{"ok":true}');
  });
});
await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
const authority = new LocalAuthority({
  policy: (request) => (request.action.type === REFUND_ACTION ? "BLOCK" : "ALLOW"),
});
await authority.start();
process.stdout.write(
  `${JSON.stringify({ upstream: `http://127.0.0.1:${upstream.address().port}`, authority: authority.baseUrl })}\n`,
);
process.on("SIGTERM", () => {
  upstream.close();
  void authority.stop().then(() => process.exit(0));
});
