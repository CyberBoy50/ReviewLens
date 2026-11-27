// Vulnerable JavaScript sample — for ReviewLens tests only.
function showUser(name) {
  document.getElementById("out").innerHTML = name; // VULN RL-JS-01
  document.write("<p>" + name + "</p>"); // VULN RL-JS-03
  eval("doSomething(" + name + ")"); // VULN RL-JS-02
}

function findUser(req, db) {
  const query = "SELECT * FROM users WHERE id = '" + req.params.id + "'"; // VULN RL-JS-04 + RL-GEN-03
  return db.query(query);
}
