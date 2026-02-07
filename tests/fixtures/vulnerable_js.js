// ============================================
// INTENTIONALLY VULNERABLE JS/NODE CODE FOR TESTING
// DO NOT USE IN PRODUCTION
// ============================================

const express = require('express');
const { exec } = require('child_process');
const mysql = require('mysql');
const axios = require('axios');
const serialize = require('node-serialize');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ----- SQL Injection (CWE-89) -----
app.get('/user', (req, res) => {
    const userId = req.query.id;
    const query = "SELECT * FROM users WHERE id = " + userId;
    db.query(query, (err, results) => {
        res.json(results);
    });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    const sql = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;
    db.query(sql, (err, results) => {
        if (results.length > 0) res.json({ success: true });
        else res.json({ success: false });
    });
});

// ----- Cross-Site Scripting / XSS (CWE-79) -----
app.get('/search', (req, res) => {
    const query = req.query.q;
    res.send(`<h1>Results for: ${query}</h1>`);
});

app.get('/profile', (req, res) => {
    const name = req.query.name;
    res.send('<div>Welcome, ' + name + '</div>');
});

// ----- Command Injection (CWE-78) -----
app.get('/ping', (req, res) => {
    const host = req.query.host;
    exec('ping -c 4 ' + host, (err, stdout) => {
        res.send(`<pre>${stdout}</pre>`);
    });
});

app.post('/convert', (req, res) => {
    const filename = req.body.filename;
    exec(`convert ${filename} output.png`, (err, stdout) => {
        res.send('Done');
    });
});

// ----- Prototype Pollution -----
app.post('/config', (req, res) => {
    const userConfig = req.body;
    const config = {};
    merge(config, userConfig);
    res.json(config);
});

function merge(target, source) {
    for (let key in source) {
        if (typeof source[key] === 'object' && source[key] !== null) {
            if (!target[key]) target[key] = {};
            merge(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

// ----- SSRF (CWE-918) -----
app.get('/fetch', async (req, res) => {
    const url = req.query.url;
    const response = await axios.get(url);
    res.json(response.data);
});

app.post('/webhook', async (req, res) => {
    const { callback_url, data } = req.body;
    await axios.post(callback_url, data);
    res.send('OK');
});

// ----- NoSQL Injection -----
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    db.collection('users').findOne({
        username: username,
        password: password
    }, (err, user) => {
        if (user) res.json({ token: 'xxx' });
        else res.status(401).json({ error: 'Invalid' });
    });
});

// ----- Insecure Deserialization (CWE-502) -----
app.post('/transfer', (req, res) => {
    const data = req.body.data;
    const obj = serialize.unserialize(data);
    res.json(obj);
});

// ----- Path Traversal (CWE-22) -----
app.get('/download', (req, res) => {
    const filename = req.query.file;
    res.sendFile('/uploads/' + filename);
});

// ----- Hardcoded Secrets -----
const JWT_SECRET = "my-super-secret-jwt-key";
const DB_PASSWORD = "root123";
const API_TOKEN = "ghp_1234567890abcdefghijklmnop";

app.listen(3000);
