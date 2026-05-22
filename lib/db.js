const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  campaigns: [],
  domains: [],
  whitePages: [],
  logs: [],
  ipRegistry: {},
  settings: { name: 'Admin', email: 'admin@blackrabbit.me', password: 'admin123' }
};

let redis = null;
const isRedis = !!process.env.UPSTASH_REDIS_REST_URL;

if (isRedis) {
  const { Redis } = require('@upstash/redis');
  redis = new Redis({
    url: process.env.UPSTASH_REDIS_REST_URL,
    token: process.env.UPSTASH_REDIS_REST_TOKEN
  });
}

const DATA_DIR = path.join(__dirname, '..', 'data');

async function get(key) {
  if (isRedis) {
    const val = await redis.get('br_' + key);
    return val || DEFAULTS[key];
  }
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
    const file = path.join(DATA_DIR, key + '.json');
    if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {}
  return DEFAULTS[key];
}

async function set(key, value) {
  if (isRedis) {
    await redis.set('br_' + key, JSON.stringify(value));
    return;
  }
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
  fs.writeFileSync(path.join(DATA_DIR, key + '.json'), JSON.stringify(value, null, 2));
}

async function loadAll() {
  const keys = ['campaigns', 'domains', 'whitePages', 'logs', 'ipRegistry', 'settings'];
  const results = {};
  if (isRedis) {
    const pipeline = redis.pipeline();
    keys.forEach(k => pipeline.get('br_' + k));
    const vals = await pipeline.exec();
    keys.forEach((k, i) => { results[k] = vals[i] || DEFAULTS[k]; });
  } else {
    for (const k of keys) results[k] = await get(k);
  }
  return results;
}

module.exports = { get, set, loadAll, isRedis };
