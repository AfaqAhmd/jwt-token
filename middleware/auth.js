const jwt = require("jsonwebtoken");

function auth(req, res, next) {
  const authHeader = req.headers.authorization;
  console.log("Auth header:", authHeader);

  if (!authHeader) return res.sendStatus(401);

  const token = authHeader.split(" ")[1];
  console.log("Token:", token);

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    console.log("Decoded:", decoded);

    req.user = decoded;
    
    next();
  } catch (err) {
    console.log("JWT error:", err.message);
    res.sendStatus(403);
  }
}

module.exports = auth;
