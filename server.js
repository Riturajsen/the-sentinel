/**
 * The Sentinel — API Server
 * Serves landing page + audit API
 */

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const express = require('express');
const path = require('path');
const fs = require('fs');
const AuditEngine = require('./audit-engine');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Serve landing page
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// === AUDIT API ===
app.post('/api/audit', async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });

  try {
    new URL(url);
  } catch {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  try {
    const engine = new AuditEngine(url);
    const results = await engine.run();

    // Update stats
    const statsFile = path.join(__dirname, 'stats.txt');
    let count = parseInt(fs.readFileSync(statsFile, 'utf8') || '0');
    count++;
    fs.writeFileSync(statsFile, count.toString());

    res.json(results);
  } catch (err) {
    console.error('Audit error:', err.message);
    res.status(500).json({ error: `Failed to audit: ${err.message}` });
  }
});

// === LEAD CAPTURE API ===
app.post('/api/lead', (req, res) => {
  const { name, email, website, plan } = req.body;
  if (!name || !email) return res.status(400).json({ error: 'Name and email required' });

  const leadsFile = path.join(__dirname, 'leads.json');
  let leads = [];
  try {
    leads = JSON.parse(fs.readFileSync(leadsFile, 'utf8'));
  } catch {}

  leads.push({
    name,
    email,
    website: website || '',
    plan: plan || 'unsure',
    timestamp: new Date().toISOString(),
    ip: req.ip
  });

  fs.writeFileSync(leadsFile, JSON.stringify(leads, null, 2));
  res.json({ success: true, message: 'Lead captured' });
});

// === STATS API ===
app.get('/api/stats', (req, res) => {
  const statsFile = path.join(__dirname, 'stats.txt');
  let count = 0;
  try { count = parseInt(fs.readFileSync(statsFile, 'utf8') || '0'); } catch {}
  res.json({ audits: count });
});

// Start
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🛡️  The Sentinel running on port ${PORT}`);
  console.log(`   http://localhost:${PORT}`);
});
