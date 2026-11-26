const mysql = require('mysql');
const knex = require('knex')({ client: 'pg' });

const pool = mysql.createPool({});

function register(app) {
  app.get('/items', (req, res) => {
    const id = req.query.id;
    pool.query('SELECT * FROM items WHERE id = ' + id, (err, rows) => res.json(rows));
    pool.query(`SELECT * FROM items WHERE id = ${id}`);
    pool.query('SELECT * FROM items WHERE id = ?', [id]);
    knex.raw('SELECT * FROM items WHERE name = ?', [req.body.name]);
    knex('items').whereRaw(`name = '${req.params.name}'`);
    const n = parseInt(id, 10);
    return sql`SELECT * FROM items WHERE id = ${n}`;
  });
}

module.exports = register;
