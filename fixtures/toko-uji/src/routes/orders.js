// Sample orders route for testing SQL Injection and IDOR detection in AiSG.
export function registerOrderRoutes(app, db) {
  app.get("/api/orders/:orderId", async (req, res) => {
    const orderId = req.params.orderId;
    // Flaw 1: raw SQL string interpolation from URL parameter (detected by Opengrep).
    // Flaw 2: missing ownership check against req.user.id (IDOR checked by AI analysis).
    const order = await db.query(`SELECT * FROM orders WHERE id = '${orderId}'`);
    if (!order) {
      return res.status(404).json({ error: "Order not found" });
    }
    return res.json(order);
  });
}
