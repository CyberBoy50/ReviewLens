// Clean JavaScript sample — safe patterns ReviewLens must NOT flag.
function showUser(name) {
  const out = document.getElementById("out");
  out.textContent = name;
}

function findUser(req, db) {
  return db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
}

function parsePayload(raw) {
  return JSON.parse(raw);
}
