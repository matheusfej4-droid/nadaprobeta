if (!process.env.VERCEL) { try { require('dotenv').config(); } catch(e) {} }
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const UAParser = require('ua-parser-js');
const db = require('./lib/db');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname)));

// ============================================================
// BOT DETECTION
// ============================================================
const BOT_PATTERNS = [
  /googlebot/i, /bingbot/i, /slurp/i, /duckduckbot/i, /baiduspider/i,
  /yandexbot/i, /sogou/i, /facebot/i, /facebookexternalhit/i,
  /ia_archiver/i, /alexabot/i, /mj12bot/i, /ahrefsbot/i, /semrushbot/i,
  /dotbot/i, /rogerbot/i, /screaming frog/i, /uptimerobot/i,
  /petalbot/i, /applebot/i, /twitterbot/i, /linkedinbot/i,
  /pinterestbot/i, /redditbot/i, /slackbot/i, /telegrambot/i,
  /whatsapp/i, /discordbot/i, /snapchat/i, /bytespider/i,
  /headlesschrome/i, /phantomjs/i, /selenium/i, /puppeteer/i,
  /playwright/i, /webdriver/i, /chrome-lighthouse/i,
  /httrack/i, /wget/i, /curl/i, /python-requests/i, /httpx/i,
  /scrapy/i, /node-fetch/i, /axios/i, /go-http-client/i,
  /java\//i, /libwww/i, /lwp-trivial/i, /mechanize/i
];

const SPY_PATTERNS = [
  /adspy/i, /bigspy/i, /spyfu/i, /similarweb/i, /builtwith/i,
  /wappalyzer/i, /whatruns/i, /ghostery/i, /adbeat/i,
  /socialpeta/i, /pipiads/i, /minea/i, /dropispy/i,
  /adspower/i, /multilogin/i, /gologin/i, /indigo/i
];

const DATACENTER_PARTIAL = [
  '13.', '18.', '34.', '35.', '52.', '54.', '3.', '15.', '16.',
  '104.196.', '104.199.', '35.186.', '35.188.', '35.190.', '35.192.',
  '35.194.', '35.196.', '35.198.', '35.199.', '35.200.', '35.201.',
  '35.202.', '35.203.', '35.204.', '35.205.', '35.206.', '35.207.',
  '20.', '40.', '51.', '65.52.', '104.40.', '104.41.',
  '104.42.', '104.43.', '104.44.', '104.45.', '104.46.', '104.47.',
  '137.116.', '137.117.', '138.91.', '157.55.', '157.56.',
  '64.233.', '66.102.', '66.249.', '72.14.', '74.125.',
  '108.177.', '142.250.', '172.217.', '173.194.', '209.85.', '216.58.',
  '159.203.', '164.90.', '165.22.', '167.71.', '167.172.',
  '128.199.', '134.209.', '138.68.', '139.59.', '142.93.',
  '143.110.', '143.198.', '144.126.', '146.190.', '147.182.',
  '157.245.', '161.35.', '162.243.', '163.47.',
  '178.62.', '178.128.', '188.166.', '192.241.', '198.199.',
  '198.211.', '199.247.', '206.189.', '207.154.', '209.97.'
];

function isBot(ua) {
  if (!ua) return { isBot: true, reason: 'User-Agent vazio' };
  for (const p of BOT_PATTERNS) {
    if (p.test(ua)) return { isBot: true, reason: 'Bot detectado: ' + ua.match(p)[0] };
  }
  return { isBot: false };
}

function isSpyTool(ua) {
  if (!ua) return { isSpy: false };
  for (const p of SPY_PATTERNS) {
    if (p.test(ua)) return { isSpy: true, reason: 'Spy Tool: ' + ua.match(p)[0] };
  }
  return { isSpy: false };
}

function isDataCenter(ip) {
  for (const prefix of DATACENTER_PARTIAL) {
    if (ip.startsWith(prefix)) return true;
  }
  return false;
}

// ============================================================
// UTM KEY VALIDATION (per-campaign unique key)
// ============================================================
function validateCampaignUTM(query, campaign) {
  if (!campaign.utmKey) return { valid: true };
  if (query.utm_content === campaign.utmKey) return { valid: true, type: 'utm_key' };
  if (query.br_key === campaign.utmKey) return { valid: true, type: 'br_key' };
  return { valid: false, reason: 'UTM de campanha ausente ou invalido' };
}

// ============================================================
// AD LIBRARY / DIRECT ACCESS DETECTION
// ============================================================
const AD_LIBRARY_PATTERNS = [
  /facebook\.com\/ads\/library/i,
  /facebook\.com\/ad_library/i,
  /fb\.com\/ads\/library/i,
  /tiktok\.com\/business\/creativecenter/i,
  /ads\.tiktok\.com/i,
  /library\.tiktok\.com/i
];

function isFromAdLibrary(referer) {
  if (!referer) return false;
  for (const p of AD_LIBRARY_PATTERNS) {
    if (p.test(referer)) return true;
  }
  return false;
}

// ============================================================
// GEO IP
// ============================================================
let geoLookup;
if (process.env.VERCEL) {
  geoLookup = async (ip, req) => {
    if (req && req.headers['x-vercel-ip-country']) return req.headers['x-vercel-ip-country'];
    try {
      const r = await fetch('http://ip-api.com/json/' + ip + '?fields=countryCode');
      const d = await r.json();
      return d.countryCode || 'XX';
    } catch(e) { return 'XX'; }
  };
} else {
  try {
    const geoip = require('geoip-lite');
    geoLookup = async (ip) => { const g = geoip.lookup(ip); return g ? g.country : 'XX'; };
  } catch (e) {
    geoLookup = async () => 'XX';
  }
}

function getClientIP(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim()
    || req.headers['x-real-ip']
    || req.connection?.remoteAddress
    || req.ip || '0.0.0.0';
}

function getOfferURL(campaign) {
  if (campaign.rotation && campaign.rotation.length > 0) {
    const all = [campaign.offerPage, ...campaign.rotation];
    return all[Math.floor(Math.random() * all.length)];
  }
  return campaign.offerPage;
}

// ============================================================
// CLOAKING ENDPOINT — GET /c/:token
// ============================================================
app.get('/c/:token', async (req, res) => {
  const start = Date.now();
  const token = req.params.token;

  const campaigns = await db.get('campaigns');
  const campaign = campaigns.find(c => c.token === token && c.status === 'active');
  if (!campaign) return res.status(404).send('Not Found');

  const ipRegistry = await db.get('ipRegistry');
  const ip = getClientIP(req);
  const ua = req.headers['user-agent'] || '';
  const parser = new UAParser(ua);
  const parsed = parser.getResult();
  const deviceType = parsed.device.type === 'mobile' ? 'Mobile' : parsed.device.type === 'tablet' ? 'Tablet' : 'Desktop';
  const osName = parsed.os.name || 'Unknown';
  const browserName = parsed.browser.name || 'Unknown';
  const country = await geoLookup(ip, req);

  let blocked = false, reason = '';

  // 1. Manual IP blacklist
  if (!blocked && campaign.blacklistIP && campaign.blacklistIP.includes(ip)) {
    blocked = true; reason = 'IP na blacklist manual';
  }

  // 2. Registry blacklist
  if (!blocked && ipRegistry[ip] && ipRegistry[ip].blacklisted) {
    blocked = true; reason = ipRegistry[ip].blacklistReason || 'IP na blacklist';
  }

  // 3. Bot detection
  if (!blocked && campaign.blockBots !== false) {
    const bc = isBot(ua);
    if (bc.isBot) {
      blocked = true; reason = bc.reason;
      ipRegistry[ip] = ipRegistry[ip] || { ip, visits: 0 };
      ipRegistry[ip].blacklisted = true;
      ipRegistry[ip].blacklistReason = reason;
    }
  }

  // 4. Spy tool detection
  if (!blocked && campaign.blockSpy !== false) {
    const sc = isSpyTool(ua);
    if (sc.isSpy) { blocked = true; reason = sc.reason; }
  }

  // 5. Data Center detection
  if (!blocked && campaign.blockDC !== false && isDataCenter(ip)) {
    blocked = true; reason = 'Data Center IP detectado';
  }

  // 6. Country filter
  if (!blocked && campaign.countries && campaign.countries.length > 0 && !campaign.countries.includes(country)) {
    blocked = true; reason = 'Pais bloqueado: ' + country;
  }
  if (!blocked && campaign.blockCountries && campaign.blockCountries.length > 0 && campaign.blockCountries.includes(country)) {
    blocked = true; reason = 'Pais na blocklist: ' + country;
  }

  // 7. Device filter
  if (!blocked && campaign.device && campaign.device !== 'all' && deviceType.toLowerCase() !== campaign.device.toLowerCase()) {
    blocked = true; reason = 'Device nao permitido: ' + deviceType;
  }

  // 8. OS filter
  if (!blocked && campaign.os && campaign.os !== 'all' && osName.toLowerCase() !== campaign.os.toLowerCase()) {
    blocked = true; reason = 'OS nao permitido: ' + osName;
  }

  // 9. Browser filter
  if (!blocked && campaign.browser && campaign.browser !== 'all' && browserName.toLowerCase() !== campaign.browser.toLowerCase()) {
    blocked = true; reason = 'Browser nao permitido: ' + browserName;
  }

  // 10. Ad Library / Direct Access block
  if (!blocked && isFromAdLibrary(req.headers['referer'] || '')) {
    blocked = true; reason = 'Acesso via Biblioteca de Anuncios';
  }

  // 11. Campaign UTM Key validation (only traffic from the ad passes)
  if (!blocked) {
    const utmCheck = validateCampaignUTM(req.query, campaign);
    if (!utmCheck.valid) { blocked = true; reason = utmCheck.reason; }
  }

  // 11. Click limit
  if (!blocked && campaign.clickLimit > 0 && (campaign.real || 0) >= campaign.clickLimit) {
    blocked = true; reason = 'Limite de clicks atingido';
  }

  // 12. ISP blacklist
  if (!blocked && campaign.blacklistISP && campaign.blacklistISP.length > 0) {
    for (const isp of campaign.blacklistISP) {
      if (ua.toLowerCase().includes(isp.toLowerCase())) {
        blocked = true; reason = 'ISP bloqueado: ' + isp; break;
      }
    }
  }

  // 13. Device locking
  if (!blocked) {
    const existing = ipRegistry[ip];
    if (existing && existing.lockedDevice && existing.lockedDevice !== deviceType) {
      blocked = true;
      reason = 'Device mudou: ' + existing.lockedDevice + ' -> ' + deviceType;
      existing.blacklisted = true;
      existing.blacklistReason = reason;
    } else if (!existing) {
      ipRegistry[ip] = { ip, lockedDevice: deviceType, os: osName, browser: browserName, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), visits: 1, blacklisted: false, blacklistReason: '' };
    } else {
      existing.lastSeen = new Date().toISOString();
      existing.visits++;
    }
  }

  // Update campaign stats
  campaign.clicks = (campaign.clicks || 0) + 1;
  if (blocked) {
    campaign.bots = (campaign.bots || 0) + 1;
    if (reason.includes('VPN') || reason.includes('Data Center')) campaign.vpn = (campaign.vpn || 0) + 1;
  } else {
    campaign.real = (campaign.real || 0) + 1;
  }

  // Log
  const logs = await db.get('logs');
  logs.unshift({
    timestamp: new Date().toISOString(),
    campaign: campaign.name, campaignId: campaign.id,
    ip, country, device: deviceType, os: osName, browser: browserName,
    userAgent: ua, referer: req.headers['referer'] || '',
    fbclid: req.query.fbclid || '', utmSource: req.query.utm_source || '',
    utmMedium: req.query.utm_medium || '', utmCampaign: req.query.utm_campaign || '',
    status: blocked ? 'blocked' : 'allowed', reason,
    responseTime: Date.now() - start
  });
  if (logs.length > 10000) logs.length = 10000;

  // Save all changes in parallel
  await Promise.all([
    db.set('campaigns', campaigns),
    db.set('ipRegistry', ipRegistry),
    db.set('logs', logs)
  ]);

  // Redirect
  const targetURL = blocked ? campaign.safePage : getOfferURL(campaign);
  if (campaign.referrerSpoof && !blocked) {
    return res.send('<html><head><meta http-equiv="refresh" content="0;url=' + targetURL + '"><script>window.location.replace("' + targetURL + '");</script></head></html>');
  }
  return res.redirect(302, targetURL);
});

// ============================================================
// AUTH
// ============================================================
app.post('/api/auth/login', async (req, res) => {
  const settings = await db.get('settings');
  const { email, password } = req.body;
  if (email === settings.email && password === settings.password) {
    return res.json({ success: true, name: settings.name, email: settings.email });
  }
  return res.status(401).json({ success: false, message: 'Email ou senha incorretos' });
});

// ============================================================
// CAMPAIGNS API
// ============================================================
app.get('/api/campaigns', async (req, res) => {
  res.json(await db.get('campaigns'));
});

app.post('/api/campaigns', async (req, res) => {
  const campaigns = await db.get('campaigns');
  const data = req.body;
  data.id = crypto.randomBytes(6).toString('hex');
  data.token = crypto.randomBytes(8).toString('hex');
  data.utmKey = 'br_' + crypto.randomBytes(5).toString('hex');
  data.status = 'active';
  data.clicks = 0; data.real = 0; data.bots = 0; data.vpn = 0;
  data.createdAt = new Date().toISOString();
  campaigns.push(data);
  await db.set('campaigns', campaigns);
  res.json(data);
});

app.put('/api/campaigns/:id', async (req, res) => {
  const campaigns = await db.get('campaigns');
  const idx = campaigns.findIndex(c => c.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Nao encontrada' });
  const keep = { id: campaigns[idx].id, token: campaigns[idx].token, clicks: campaigns[idx].clicks, real: campaigns[idx].real, bots: campaigns[idx].bots, vpn: campaigns[idx].vpn, createdAt: campaigns[idx].createdAt, status: campaigns[idx].status };
  campaigns[idx] = { ...req.body, ...keep };
  await db.set('campaigns', campaigns);
  res.json(campaigns[idx]);
});

app.delete('/api/campaigns/:id', async (req, res) => {
  let campaigns = await db.get('campaigns');
  campaigns = campaigns.filter(c => c.id !== req.params.id);
  await db.set('campaigns', campaigns);
  res.json({ success: true });
});

app.post('/api/campaigns/:id/toggle', async (req, res) => {
  const campaigns = await db.get('campaigns');
  const camp = campaigns.find(c => c.id === req.params.id);
  if (!camp) return res.status(404).json({ error: 'Nao encontrada' });
  camp.status = camp.status === 'active' ? 'paused' : 'active';
  await db.set('campaigns', campaigns);
  res.json(camp);
});

// ============================================================
// DOMAINS API
// ============================================================
app.get('/api/domains', async (req, res) => {
  res.json(await db.get('domains'));
});

app.post('/api/domains', async (req, res) => {
  const domains = await db.get('domains');
  const data = { ...req.body, id: crypto.randomBytes(6).toString('hex'), createdAt: new Date().toISOString() };
  domains.push(data);
  await db.set('domains', domains);
  res.json(data);
});

app.delete('/api/domains/:id', async (req, res) => {
  let domains = await db.get('domains');
  domains = domains.filter(d => d.id !== req.params.id);
  await db.set('domains', domains);
  res.json({ success: true });
});

// ============================================================
// WHITE PAGES API
// ============================================================
app.get('/api/whitepages', async (req, res) => {
  res.json(await db.get('whitePages'));
});

app.post('/api/whitepages', async (req, res) => {
  const wps = await db.get('whitePages');
  const data = { ...req.body, id: crypto.randomBytes(6).toString('hex'), createdAt: new Date().toISOString() };
  wps.push(data);
  await db.set('whitePages', wps);
  res.json(data);
});

app.delete('/api/whitepages/:id', async (req, res) => {
  let wps = await db.get('whitePages');
  wps = wps.filter(w => w.id !== req.params.id);
  await db.set('whitePages', wps);
  res.json({ success: true });
});

// ============================================================
// LOGS API
// ============================================================
app.get('/api/logs', async (req, res) => {
  let logs = await db.get('logs');
  if (req.query.campaignId) logs = logs.filter(l => l.campaignId === req.query.campaignId);
  if (req.query.status) logs = logs.filter(l => l.status === req.query.status);
  if (req.query.country) logs = logs.filter(l => l.country === req.query.country.toUpperCase());
  res.json(logs.slice(0, 500));
});

app.delete('/api/logs', async (req, res) => {
  await db.set('logs', []);
  res.json({ success: true });
});

// ============================================================
// STATS API
// ============================================================
app.get('/api/stats', async (req, res) => {
  const campaigns = await db.get('campaigns');
  const logs = await db.get('logs');
  let totalClicks = 0, realVisitors = 0, botsBlocked = 0, vpnBlocked = 0;
  campaigns.forEach(c => { totalClicks += c.clicks || 0; realVisitors += c.real || 0; botsBlocked += c.bots || 0; vpnBlocked += c.vpn || 0; });
  const activeCampaigns = campaigns.filter(c => c.status === 'active').length;
  const last7days = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(); d.setDate(d.getDate() - i);
    const ds = d.toISOString().split('T')[0];
    const dayLogs = logs.filter(l => l.timestamp.startsWith(ds));
    last7days.push({ date: ds, day: d.toLocaleDateString('pt-BR', { weekday: 'short' }), real: dayLogs.filter(l => l.status === 'allowed').length, blocked: dayLogs.filter(l => l.status === 'blocked').length });
  }
  res.json({ totalClicks, realVisitors, botsBlocked, vpnBlocked, activeCampaigns, last7days });
});

// ============================================================
// IP REGISTRY API
// ============================================================
app.get('/api/ips', async (req, res) => {
  res.json(Object.values(await db.get('ipRegistry')));
});

app.post('/api/ips/:ip/blacklist', async (req, res) => {
  const reg = await db.get('ipRegistry');
  const ip = req.params.ip;
  if (!reg[ip]) reg[ip] = { ip, lockedDevice: '', firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), visits: 0 };
  reg[ip].blacklisted = true;
  reg[ip].blacklistReason = req.body.reason || 'Blacklist manual';
  await db.set('ipRegistry', reg);
  res.json({ success: true });
});

app.post('/api/ips/:ip/unblock', async (req, res) => {
  const reg = await db.get('ipRegistry');
  if (reg[req.params.ip]) { reg[req.params.ip].blacklisted = false; reg[req.params.ip].blacklistReason = ''; }
  await db.set('ipRegistry', reg);
  res.json({ success: true });
});

app.delete('/api/ips', async (req, res) => {
  await db.set('ipRegistry', {});
  res.json({ success: true });
});

// ============================================================
// SETTINGS API
// ============================================================
app.get('/api/settings', async (req, res) => {
  const s = await db.get('settings');
  const { password, ...safe } = s;
  res.json(safe);
});

app.put('/api/settings', async (req, res) => {
  const s = await db.get('settings');
  Object.assign(s, req.body);
  await db.set('settings', s);
  res.json({ success: true });
});

// ============================================================
// SERVE DASHBOARD
// ============================================================
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ============================================================
// LOCAL or VERCEL
// ============================================================
if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log('');
    console.log('  BLACKRABBIT Cloaker v2.0');
    console.log('  Dashboard: http://localhost:' + PORT);
    console.log('  Cloaking:  http://localhost:' + PORT + '/c/{token}');
    console.log('  Storage:   ' + (db.isRedis ? 'Upstash Redis' : 'Local JSON'));
    console.log('');
  });
}

module.exports = app;
