const http = require("node:http");

function startTokoUjiServer({ port = 0, host = "127.0.0.1" } = {}) {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", `http://${host}`);

    // Deliberately weak CORS configuration for live security testing fixtures.
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Content-Type", "application/json; charset=utf-8");

    if (reqUrl.pathname === "/" || reqUrl.pathname === "/health") {
      res.writeHead(200);
      res.end(JSON.stringify({ ok: true, service: "toko-uji-fixture" }));
      return;
    }

    if (reqUrl.pathname.startsWith("/api/orders/")) {
      const id = reqUrl.pathname.split("/").pop();
      res.writeHead(200);
      res.end(JSON.stringify({ orderId: id, email: "buyer@example.local", total: 150000 }));
      return;
    }

    if (reqUrl.pathname === "/api/admin/stats") {
      if (req.headers.authorization !== "Bearer test-stage3-token") {
        res.writeHead(401);
        res.end(JSON.stringify({ error: "Authentication required" }));
        return;
      }
      res.writeHead(200);
      res.end(JSON.stringify({ totalOrders: 42, note: "Sample admin area" }));
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: "Not found" }));
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({
        server,
        url: `http://${host}:${addr.port}`,
        close: () => new Promise((resClose) => server.close(() => resClose()))
      });
    });
  });
}

module.exports = { startTokoUjiServer };

if (require.main === module) {
  const port = Number.parseInt(process.env.PORT || "3099", 10);
  startTokoUjiServer({ port }).then((started) => {
    console.log(`Sample test server listening at ${started.url}`);
  });
}
