const express = require("express");
const cors = require("cors");
const tls = require("tls");

const app = express();
app.use(cors());

app.get("/api/ssl", (req, res) => {
  const host = req.query.host;
  if (!host) return res.status(400).json({ error: "Host required" });

  const socket = tls.connect(
    {
      host,
      port: 443,
      servername: host,
      rejectUnauthorized: false,
      timeout: 7000
    },
    () => {
      const cert = socket.getPeerCertificate();
      socket.end();

      if (!cert || !cert.valid_to) {
        return res.status(502).json({ error: "No certificate found" });
      }

      const now = new Date();
      const validTo = new Date(cert.valid_to);
      const expired = now > validTo;
      const daysLeft = Math.ceil((validTo - now) / (1000 * 60 * 60 * 24));

      res.json({
        host,
        issuer: cert.issuer,
        subject: cert.subject,
        valid_from: cert.valid_from,
        valid_to: cert.valid_to,
        expired,
        days_left: daysLeft
      });
    }
  );

  socket.on("error", (err) => {
    res.status(502).json({ error: "TLS error", details: err.message });
  });

  socket.on("timeout", () => {
    socket.destroy();
    res.status(504).json({ error: "Timeout" });
  });
});

app.listen(5050, () => {
  console.log("SSL API running on http://localhost:5050");
});

