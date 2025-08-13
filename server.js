const express = require('express');
const path = require('path');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';

// --- Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// --- DB setup
const db = new sqlite3.Database(path.join(__dirname, 'database.sqlite'));

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS todos (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      details TEXT,
      status TEXT DEFAULT 'todo', -- 'todo' | 'inprogress' | 'done'
      tag TEXT,
      due_date TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);
});

// --- Helpers
function signToken(user) {
  return jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// --- Auth routes
app.post('/api/register', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email & password required' });
  const hash = bcrypt.hashSync(password, 10);
  const stmt = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)');
  stmt.run([email.toLowerCase(), hash], function (err) {
    if (err) {
      if (String(err).includes('UNIQUE')) return res.status(409).json({ error: 'Email already registered' });
      return res.status(500).json({ error: 'Failed to register' });
    }
    const user = { id: this.lastID, email: email.toLowerCase() };
    res.json({ token: signToken(user), user });
  });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email & password required' });
  db.get('SELECT * FROM users WHERE email = ?', [email.toLowerCase()], (err, row) => {
    if (err || !row) return res.status(401).json({ error: 'Invalid credentials' });
    if (!bcrypt.compareSync(password, row.password_hash)) return res.status(401).json({ error: 'Invalid credentials' });
    const user = { id: row.id, email: row.email };
    res.json({ token: signToken(user), user });
  });
});

// --- ToDo CRUD
app.get('/api/todos', auth, (req, res) => {
  db.all('SELECT * FROM todos WHERE user_id = ? ORDER BY created_at DESC', [req.user.id], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json(rows);
  });
});

app.post('/api/todos', auth, (req, res) => {
  const { title, details, status = 'todo', tag = '', due_date = '' } = req.body || {};
  if (!title) return res.status(400).json({ error: 'Title required' });
  const stmt = db.prepare(`
    INSERT INTO todos (user_id, title, details, status, tag, due_date)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  stmt.run([req.user.id, title, details || '', status, tag, due_date], function (err) {
    if (err) return res.status(500).json({ error: 'DB insert error' });
    db.get('SELECT * FROM todos WHERE id = ?', [this.lastID], (e, row) => res.json(row));
  });
});

app.put('/api/todos/:id', auth, (req, res) => {
  const { id } = req.params;
  const { title, details, status, tag, due_date } = req.body || {};
  const stmt = db.prepare(`
    UPDATE todos
    SET title = COALESCE(?, title),
        details = COALESCE(?, details),
        status = COALESCE(?, status),
        tag = COALESCE(?, tag),
        due_date = COALESCE(?, due_date),
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND user_id = ?
  `);
  stmt.run([title, details, status, tag, due_date, id, req.user.id], function (err) {
    if (err) return res.status(500).json({ error: 'DB update error' });
    db.get('SELECT * FROM todos WHERE id = ? AND user_id = ?', [id, req.user.id], (e, row) => {
      if (!row) return res.status(404).json({ error: 'Not found' });
      res.json(row);
    });
  });
});

app.delete('/api/todos/:id', auth, (req, res) => {
  const { id } = req.params;
  const stmt = db.prepare('DELETE FROM todos WHERE id = ? AND user_id = ?');
  stmt.run([id, req.user.id], function (err) {
    if (err) return res.status(500).json({ error: 'DB delete error' });
    if (this.changes === 0) return res.status(404).json({ error: 'Not found' });
    res.json({ ok: true });
  });
});

// Fallback to SPA
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public/index.html'));
});

app.listen(PORT, () => console.log(`✅ Server running at http://localhost:${PORT}`));
