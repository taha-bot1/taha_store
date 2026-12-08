const express = require("express");

const app = express();
app.use(express.json());

app.get("/", (req, res) => {
  res.send("TAHA STORE Backend is running!");
});

app.get("/health", (req, res) => {
  res.json({ status: "OK" });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`TAHA STORE running on port ${PORT}`);
});
