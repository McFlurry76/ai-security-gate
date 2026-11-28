// Contoh rute pesanan untuk mengetes deteksi SQL Injection dan IDOR pada AiSG.
export function registerOrderRoutes(app, db) {
  app.get("/api/orders/:orderId", async (req, res) => {
    const orderId = req.params.orderId;
    // Celah 1: penyusunan SQL langsung dari parameter URL (Opengrep).
    // Celah 2: tidak mengecek kepemilikan pesanan terhadap req.user.id (IDOR oleh AI).
    const order = await db.query(`SELECT * FROM orders WHERE id = '${orderId}'`);
    if (!order) {
      return res.status(404).json({ error: "Pesanan tidak ditemukan" });
    }
    return res.json(order);
  });
}
