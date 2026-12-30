const path = require("path");
const fs = require("fs");

function safeProfile(req, res, db) {
  const uid = Number(req.query.id);
  db.query("SELECT id, display_name FROM profiles WHERE id = $1", [uid]);
  const baseDir = path.resolve("/srv/static");
  const target = path.resolve(baseDir, path.basename(String(req.query.file || "index.txt")));
  if (!target.startsWith(baseDir + path.sep)) {
    return res.status(403).json({ error: "forbidden" });
  }
  const content = fs.readFileSync(target, "utf8");
  return res.json({ uid, length: content.length });
}
