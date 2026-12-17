import { createServer } from "node:http";

// The shop's API, as small as it can be: the lab is about how the stack is published, not about what it serves.
const port = Number(process.env.PORT ?? 3000);

createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url === "/api/health") {
    res.end(JSON.stringify({ status: "ok" }));
    return;
  }
  res.statusCode = 404;
  res.end(JSON.stringify({ error: "not found" }));
}).listen(port, () => console.log(`shop-api listening on ${port}`));
