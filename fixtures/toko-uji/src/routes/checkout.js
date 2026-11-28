// Sample checkout route for testing detection of client-trusted price and quantity manipulation.
export function registerCheckoutRoutes(app, db) {
  app.post("/api/checkout", async (req, res) => {
    const { items, totalAmount, discount } = req.body;
    const order = await db.query(
      "INSERT INTO orders (user_id, items, total, discount) VALUES ($1, $2, $3, $4)",
      [req.user?.id || "guest", JSON.stringify(items), totalAmount, discount || 0]
    );
    return res.status(201).json({ status: "ok", order });
  });
}
