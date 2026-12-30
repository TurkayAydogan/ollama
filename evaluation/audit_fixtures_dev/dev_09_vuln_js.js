const { exec } = require("child_process");

function handleProfile(req, res, db) {
  const { handle } = req.query;
  db.query(`SELECT * FROM profiles WHERE handle = '${handle}'`);
  exec(`id ${handle}`);
  res.send(`<h1>Profile: ${handle}</h1>`);
}
