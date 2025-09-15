// server.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs'); // ✅ only one bcrypt import
const mysql = require('mysql2/promise');
const { google } = require('googleapis');
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json());

// MySQL pool
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// Google Sheets client helper
async function appendToSheet(rowArray) {
  let auth;
  if (process.env.GOOGLE_SERVICE_ACCOUNT_KEY) {
    const creds = JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_KEY);
    auth = new google.auth.GoogleAuth({
      credentials: creds,
      scopes: ['https://www.googleapis.com/auth/spreadsheets']
    });
  } else {
    auth = new google.auth.GoogleAuth({
      keyFile: process.env.GOOGLE_APPLICATION_CREDENTIALS,
      scopes: ['https://www.googleapis.com/auth/spreadsheets']
    });
  }

  const authClient = await auth.getClient();
  const sheets = google.sheets({ version: 'v4', auth: authClient });

  await sheets.spreadsheets.values.append({
    spreadsheetId: process.env.GOOGLE_SHEET_ID,
    range: process.env.GOOGLE_SHEET_RANGE || 'Sheet1!A:D',
    valueInputOption: 'USER_ENTERED',
    requestBody: {
      values: [rowArray]
    },
  });
}

// 🔐 Login Route
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;

  try {
    const [rows] = await pool.execute("SELECT * FROM users WHERE email = ?", [email]); // ✅ fixed db -> pool

    if (rows.length === 0) {
      return res.status(400).json({ message: "User not found" });
    }

    const user = rows[0];

    const isMatch = await bcrypt.compare(password, user.passwordHash);
    if (!isMatch) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET || "fallback_secret",
      { expiresIn: "1h" }
    );

    res.json({
      message: "Login successful",
      token,
      user: { id: user.id, fullName: user.fullName, email: user.email }
    });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ message: "Server error" });
  }
});

// 📝 Signup Route
app.post('/api/signup', async (req, res) => {
  try {
    const { fullName, email, phone, password } = req.body;
    if (!fullName || !email || !phone || !password) {
      return res.status(400).json({ message: 'Missing required fields' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ message: 'Invalid email' });
    }

    const conn = await pool.getConnection();
    try {
      const [rows] = await conn.execute(
        'SELECT id FROM users WHERE email = ? OR phone = ? LIMIT 1',
        [email, phone]
      );
      if (rows.length) {
        return res.status(409).json({ message: 'User with same email or phone already exists' });
      }

      const hash = await bcrypt.hash(password, 10);

      const [result] = await conn.execute(
        'INSERT INTO users (fullName, email, phone, passwordHash) VALUES (?, ?, ?, ?)',
        [fullName, email, phone, hash]
      );

      // append to Google Sheet (don’t break DB if Sheets fails)
      try {
        await appendToSheet([fullName, email, phone, new Date().toISOString()]);
      } catch (sheetErr) {
        console.error('Google Sheets append failed', sheetErr);
      }

      res.status(201).json({ message: 'User created' });
    } catch (err) {
      console.error("DB error:", err);
      res.status(500).json({ message: 'Database error' });
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error("Server error:", err);
    res.status(500).json({ message: 'Server error' });
  }
});

const PORT = process.env.PORT || 5000;
app.get('/', (req, res) => {
  res.send('Backend is running ✅');
});

app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));

