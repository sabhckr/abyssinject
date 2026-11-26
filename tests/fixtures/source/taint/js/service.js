const mysql = require('mysql');

const pool = mysql.createPool({});

function findUser(name) {
  return pool.query("SELECT * FROM users WHERE name = '" + name + "'");
}

function findOrder(id) {
  const n = parseInt(id, 10);
  return pool.query(`SELECT * FROM orders WHERE id = ${n}`);
}

function router(app) {
  app.get('/users', (req, res) => {
    findUser(req.query.name);
    findOrder(req.query.id);
    pool.query('SELECT * FROM users WHERE id = ?', [req.query.id]);
    const col = req.query.sort;
    pool.query('SELECT * FROM users ORDER BY ' + pool.escape(col));
  });
}

module.exports = router;
