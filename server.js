const http = require('http');
const fs = require('fs');
const path = require('path');
const dns = require('dns').promises;
const https = require('https');
const { URL } = require('url');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');

const REQUEST_TIMEOUT_MS = 7000;
const PROBE_TIMEOUT_MS = 3000;
const PROBE_IP_LIMIT = 6;
const USER_AGENT = 'CloudHostInspector/3.0';

const EDGE_HEADER_HINTS = [
  /\bcf-ray\b/i,
  /\bcf-cache-status\b/i,
  /\bx-cache\b/i,
  /\bx-served-by\b/i,
  /\bx-amz-cf-id\b/i,
  /\bx-amz-cf-pop\b/i,
  /\bx-vercel-id\b/i,
  /\bx-nf-request-id\b/i,
  /\bx-azure-ref\b/i,
  /\bx-msedge\b/i,
  /\bx-arr\b/i,
  /\bx-trafficserver-cache-state\b/i,
  /\bcloudflare\b/i,
  /\bakamai\b/i,
  /\bfastly\b/i,
];

const PROVIDER_RULES = [
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    category: 'edge',
    asn: ['13335'],
    signals: {
      cname: [/cloudflare\.net$/i, /\.cloudflare\.com$/i],
      ns: [/cloudflare\./i, /ns[0-9]+\.cloudflare\.com$/i],
      ptr: [/cloudflare/i],
      txt: [/cloudflare/i],
      org: [/\bcloudflare\b/i],
      headers: [/\bcf-ray\b/i, /\bcf-cache-status\b/i, /server:\s*cloudflare/i, /\bx-cf-request-id\b/i],
      cert: [/cloudflare/i],
      ip: [/\bAS\d+\s+Cloudflare/i],
      probe: [/cloudflare/i],
    },
    weights: { cname: 80, ns: 50, ptr: 20, txt: 20, org: 40, headers: 70, cert: 25, ip: 25, asn: 60, probe: 40 },
  },
  {
    id: 'aws',
    name: 'AWS (CloudFront / AWS infra)',
    category: 'platform',
    asn: ['16509', '14618'],
    signals: {
      cname: [/\.cloudfront\.net$/i, /\.elb\.amazonaws\.com$/i, /amazonaws\.com$/i],
      ns: [/amazonaws\.com$/i],
      ptr: [/amazon|aws|cloudfront|elb/i],
      txt: [/amazon|aws|cloudfront/i],
      org: [/amazon|aws|amazon\s+web\s+services/i, /AS\d{2,6}\s+Amazon/i],
      headers: [/\bx-amz-cf-id\b/i, /\bx-amz-cf-pop\b/i, /\bvia:\s*1\.1\s*cloudfront/i, /\bserver:\s*cloudfront/i],
      cert: [/Amazon|AWS|CloudFront/i],
      ip: [/\bAS\d+\s+Amazon/i],
      probe: [/amazon|aws/i],
    },
    weights: { cname: 85, ns: 30, ptr: 25, txt: 20, org: 50, headers: 70, cert: 30, ip: 25, asn: 50, probe: 35 },
  },
  {
    id: 'azure-cdn',
    name: 'Azure CDN',
    category: 'edge',
    asn: ['8075'],
    signals: {
      cname: [/\.azureedge\.net$/i, /\.azurefd\.net$/i, /\.trafficmanager\.net$/i],
      ns: [/\.azure-dns\.com$/i, /azure\./i],
      ptr: [/azure|microsoft/i],
      org: [/Microsoft|Azure/i],
      headers: [/x-azure-ref/i, /x-msedge/i, /server:\s*.*arr\b/i, /x-arr-(log-id|sslcert|trace|request-id)/i],
      cert: [/Microsoft|Azure/i],
      ip: [/\bAS\d+\s+Microsoft/i],
      probe: [/azure|microsoft/i],
    },
    weights: { cname: 85, ns: 30, ptr: 20, org: 35, headers: 70, cert: 28, ip: 20, asn: 48, probe: 35 },
  },
  {
    id: 'google-cloud',
    name: 'Google Cloud Platform',
    category: 'platform',
    asn: ['15169'],
    signals: {
      cname: [/\.googlehosted\.com$/i, /\.appspot\.com$/i, /\.googleapis\.com$/i, /\.googleusercontent\.com$/i, /\.run\.app$/i],
      ns: [/ns-cloud-c\d+\.googleusercontent\.com$/i, /\.googledomains\.com$/i],
      ptr: [/google|googleusercontent/i],
      txt: [/google/i],
      org: [/Google|Alphabet/i, /\bAS\d+\s+Google/i],
      headers: [/x-goog/i, /x-cloud-trace-context/i, /server:\s*Google/i, /alt-svc:\s*'h3='?/i],
      cert: [/Google|GTS|Google Trust Services/i],
      ip: [/\bAS\d+\s+Google/i],
      probe: [/google/i],
    },
    weights: { cname: 80, ns: 35, ptr: 15, txt: 22, org: 40, headers: 58, cert: 30, ip: 20, asn: 45, probe: 30 },
  },
  {
    id: 'akamai',
    name: 'Akamai',
    category: 'edge',
    asn: ['20940'],
    signals: {
      cname: [/\.(?:akamaized|edgesuite|edgekey)\.net$/i],
      ns: [/akamai\.net$/i],
      ptr: [/akamai/i],
      org: [/Akamai/i],
      headers: [/akamai/i, /x-akamai-transformed/i, /via:\s*1\.1.*akamai/i, /x-cache:/i],
      cert: [/Akamai/i],
      ip: [/\bAS\d+\s+Akamai/i],
      probe: [/akamai/i],
    },
    weights: { cname: 90, ns: 32, ptr: 20, org: 38, headers: 68, cert: 25, ip: 22, asn: 48, probe: 32 },
  },
  {
    id: 'fastly',
    name: 'Fastly',
    category: 'edge',
    asn: ['54113'],
    signals: {
      cname: [/\.fastly\.net$/i],
      ns: [/fastly\.net$/i],
      ptr: [/fastly/i],
      org: [/Fastly/i],
      headers: [/\bfastly\b/i, /x-served-by/i, /x-cache:/i, /x-timer/i],
      cert: [/Fastly/i],
      ip: [/\bAS\d+\s+Fastly/i],
      probe: [/fastly/i],
    },
    weights: { cname: 88, ns: 33, ptr: 20, org: 35, headers: 60, cert: 24, ip: 18, asn: 44, probe: 32 },
  },
  {
    id: 'vercel',
    name: 'Vercel',
    category: 'platform',
    signals: {
      cname: [/\.vercel\.app$/i],
      ns: [/zeit\.vercel\.dns/i, /vercel\.net$/i],
      headers: [/\bx-vercel-id\b/i, /server:\s*Vercel/i, /x-vercel-cache/i, /via:\s*1\.1\s*vercel/i],
      txt: [/vercel\.com/i, /_vercel/i],
      org: [/Vercel/i],
      cert: [/Vercel/i],
      ip: [/\bAS\d+\s+Vercel/i],
      probe: [/vercel/i],
    },
    weights: { cname: 75, ns: 28, headers: 60, txt: 22, org: 30, cert: 24, ip: 12, asn: 15, probe: 35 },
  },
  {
    id: 'netlify',
    name: 'Netlify',
    category: 'platform',
    asn: ['13335'],
    signals: {
      cname: [/\.netlify\.app$/i],
      headers: [/server:\s*Netlify/i, /x-nf-request-id/i, /x-nf-edge-ip/i],
      txt: [/_netlify/i, /netlify/i],
      org: [/Netlify/i],
      cert: [/Netlify/i],
      ip: [/\bAS\d+\s+Netlify/i],
      probe: [/netlify/i],
    },
    weights: { cname: 80, headers: 58, txt: 24, org: 35, cert: 22, ip: 12, asn: 20, probe: 32 },
  },
  {
    id: 'heroku',
    name: 'Heroku',
    category: 'platform',
    asn: ['14061'],
    signals: {
      cname: [/\.herokuapp\.com$/i],
      ns: [/herokudns\.com$/i],
      headers: [/x-request-id/i, /server:\s*Cowboy/i, /via:\s*1\.1\s*heroku/i, /x-heroku.*queue/i],
      txt: [/herokudns\.com/i],
      org: [/Heroku|Salesforce/i],
      cert: [/Heroku/i],
      ip: [/\bAS\d+\s+Heroku/i],
      probe: [/heroku/i],
    },
    weights: { cname: 80, ns: 30, headers: 50, txt: 20, org: 35, cert: 22, ip: 18, asn: 20, probe: 32 },
  },
  {
    id: 'digitalocean',
    name: 'DigitalOcean',
    category: 'platform',
    asn: ['14061'],
    signals: {
      cname: [/\.digitaloceanspaces\.com$/i, /\.ondigitalocean\.com$/i],
      ns: [/digitalocean\.com$/i],
      org: [/DigitalOcean/i],
      cert: [/DigitalOcean/i],
      ip: [/\bAS\d+\s+DigitalOcean/i],
      txt: [/digitalocean/i],
      headers: [/server:\s*DigitalOcean/i],
      probe: [/digitalocean/i],
    },
    weights: { cname: 70, ns: 35, org: 35, cert: 20, ip: 16, txt: 18, headers: 25, asn: 42, probe: 28 },
  },
  {
    id: 'oracle',
    name: 'Oracle Cloud',
    category: 'platform',
    asn: ['31898', '31897'],
    signals: {
      cname: [/\.oraclecloud\.com$/i, /\.oracle\.com$/i],
      ns: [/oracle\.com$/i],
      org: [/Oracle/i],
      cert: [/Oracle/i],
      ip: [/\bAS\d+\s+Oracle/i],
      probe: [/oracle/i],
    },
    weights: { cname: 65, ns: 24, org: 35, cert: 22, ip: 20, asn: 42, probe: 24 },
  },
];

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function normalizeDomain(raw = '') {
  const trimmed = safeString(raw).trim().toLowerCase();
  if (!trimmed) return '';
  const withoutProtocol = trimmed.replace(/^https?:\/\//i, '');
  return withoutProtocol
    .split('/')[0]
    .split('?')[0]
    .split('#')[0]
    .replace(/\.$/, '');
}

function safeString(value) {
  if (value === null || value === undefined) return '';
  return String(value);
}

function unique(arr) {
  return Array.from(new Set((arr || []).map(safeString).map((v) => v.trim()).filter(Boolean)));
}

function uniqueBySource(evidences) {
  const seen = new Set();
  return evidences.filter((item) => {
    const key = `${item.source}|${item.hit}|${item.detail || ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function joinList(list) {
  return unique((list || []).map(safeString)).join(' | ');
}

function flattenTxt(records) {
  if (!records || !Array.isArray(records)) return [];
  return records
    .map((r) => (Array.isArray(r) ? r.join('') : safeString(r)).trim())
    .filter(Boolean);
}

function collectTextHits(text = '', patterns = []) {
  const value = safeString(text).toLowerCase();
  const hits = [];
  for (const regex of patterns) {
    if (regex.test(value)) hits.push(regex.source);
  }
  return unique(hits);
}

function hasCloudTerms(text = '') {
  return /cloudflare|amazon|aws|azure|google|akamai|fastly|vercel|netlify|heroku|digitalocean|linode|vultr|hetzner|oracle|alibaba|cloudfront|trafficmanager|azureedge|herokuapp|gcp/i.test(
    safeString(text).toLowerCase()
  );
}

function parseAsnFromText(value) {
  const text = safeString(value);
  const exact = text.match(/\bAS\s*(\d{2,10})\b/i);
  if (exact) return exact[1];
  const fallback = text.match(/\b(\d{2,10})\b/);
  return fallback ? fallback[1] : '';
}

function parseAsnSet(values = []) {
  const set = new Set();
  for (const value of values) {
    const asn = parseAsnFromText(value);
    if (asn) set.add(asn);
  }
  return set;
}

function matchWildcard(pattern, domain) {
  const p = safeString(pattern).trim().toLowerCase();
  const d = safeString(domain).trim().toLowerCase();
  if (!p || !d) return false;
  if (p === d) return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(2);
    return d === suffix || d.endsWith(`.${suffix}`);
  }
  return p.includes(d) || d.includes(p);
}

function certMatchesDomain(cert, domain) {
  if (!cert) return false;

  const candidates = [];
  if (cert.subject?.CN) candidates.push(cert.subject.CN);
  if (cert.subject?.O) candidates.push(cert.subject.O);
  if (cert.issuer?.CN) candidates.push(cert.issuer.CN);
  if (cert.issuer?.O) candidates.push(cert.issuer.O);

  if (cert.subjectaltname) {
    const tokens = safeString(cert.subjectaltname)
      .split(',')
      .map((item) => item.trim())
      .map((item) => item.replace(/^DNS:/i, '').replace(/^dns:/i, ''));

    for (const token of tokens) {
      candidates.push(token);
    }
  }

  return unique(candidates).some((entry) => matchWildcard(entry, domain));
}

function isEdgeLikeHeader(headerText = '') {
  const text = safeString(headerText).toLowerCase();
  return EDGE_HEADER_HINTS.some((re) => re.test(text));
}

function headersToText(headers) {
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join(' | ');
}

async function fetchJson(url, timeoutMs = REQUEST_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const req = https.get(url, {
      headers: {
        'user-agent': USER_AGENT,
        accept: 'application/json',
      },
      timeout: timeoutMs,
    }, (res) => {
      let body = '';
      res.on('data', (chunk) => {
        body += chunk;
        if (body.length > 30000) res.destroy();
      });
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          resolve({ ok: false, status: res.statusCode, error: `HTTP ${res.statusCode}` });
          return;
        }
        try {
          resolve({ ok: true, status: res.statusCode, data: JSON.parse(body || '{}') });
        } catch {
          resolve({ ok: false, status: res.statusCode, error: 'invalid json' });
        }
      });
    });

    req.on('error', () => resolve({ ok: false, error: 'request error' }));
    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
      resolve({ ok: false, error: 'timeout' });
    });
  });
}

async function fetchIpMeta(ip) {
  const normalizedIp = safeString(ip);

  const ipinfo = await fetchJson(`https://ipinfo.io/${normalizedIp}/json`);
  if (ipinfo.ok && ipinfo.data && typeof ipinfo.data === 'object') {
    const d = ipinfo.data;
    const org = safeString(d.org || '');
    const asn = parseAsnFromText(org) || (typeof d.asn === 'string' ? parseAsnFromText(d.asn) : '');

    if (org || d.city || d.region || d.country || asn) {
      return {
        ip: d.ip || normalizedIp,
        city: d.city || '',
        region: d.region || '',
        country: d.country || '',
        org,
        asn,
        raw: d,
      };
    }
  }

  const ipwho = await fetchJson(`https://ipwho.is/${normalizedIp}`);
  if (ipwho.ok && ipwho.data && ipwho.data.success) {
    const c = ipwho.data;
    const org = [c.connection?.org, c.connection?.asn].filter(Boolean).join(' ');
    return {
      ip: normalizedIp,
      city: c.city || '',
      region: c.region || '',
      country: c.country_code || '',
      org,
      asn: parseAsnFromText(c.connection?.asn) || parseAsnFromText(org),
      raw: c,
    };
  }

  const bgp = await fetchJson(`https://api.bgpview.io/ip/${normalizedIp}`);
  if (bgp.ok && bgp.data) {
    const asnData = bgp.data.asn || {};
    return {
      ip: normalizedIp,
      city: '',
      region: '',
      country: '',
      org: [asnData.name, asnData.description].filter(Boolean).join(' '),
      asn: parseAsnFromText(asnData.asn || asnData.asn_id || ''),
      raw: bgp.data,
    };
  }

  return {
    ip: normalizedIp,
    error: 'ipinfo/ipwhois/bgp failed',
  };
}

async function resolveDns(host) {
  const out = { a: [], aaaa: [], cnameChain: [], ns: [], txt: [], mx: [], soa: '' };

  const settled = await Promise.allSettled([
    dns.resolve4(host),
    dns.resolve6(host),
    dns.resolveNs(host),
    dns.resolveTxt(host),
    dns.resolveMx(host),
    dns.resolveSoa(host),
  ]);

  out.a = settled[0].status === 'fulfilled' ? unique(settled[0].value || []) : [];
  out.aaaa = settled[1].status === 'fulfilled' ? unique(settled[1].value || []) : [];
  out.ns = settled[2].status === 'fulfilled' ? unique(settled[2].value || []) : [];
  out.txt = settled[3].status === 'fulfilled' ? unique(flattenTxt(settled[3].value || [])) : [];
  out.mx = settled[4].status === 'fulfilled' ? unique((settled[4].value || []).map((r) => r.exchange).filter(Boolean)) : [];
  out.soa = settled[5].status === 'fulfilled' && settled[5].value ? safeString(settled[5].value.nsname) : '';

  let current = host;
  for (let i = 0; i < 8; i++) {
    try {
      const c = await dns.resolveCname(current);
      const next = safeString(c?.[0]).replace(/\.$/, '');
      if (!next) break;
      out.cnameChain.push(next);
      current = next;
    } catch {
      break;
    }
  }

  return out;
}

function requestUrlForSignals(urlStr, timeoutMs = REQUEST_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const target = new URL(urlStr);
    const transport = target.protocol === 'https:' ? https : require('http');
    const req = transport.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        path: target.pathname + target.search,
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          'user-agent': USER_AGENT,
          accept: '*/*',
        },
      },
      (res) => {
        const headers = {};
        for (const [name, value] of Object.entries(res.headers)) {
          headers[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : safeString(value);
        }

        const cert = res.socket && typeof res.socket.getPeerCertificate === 'function' ? res.socket.getPeerCertificate(true) : null;
        const location = res.headers.location ? safeString(res.headers.location) : '';

        res.resume();
        res.on('end', () => {
          resolve({
            ok: true,
            statusCode: res.statusCode || 0,
            protocol: target.protocol.replace(':', ''),
            headers,
            location,
            url: urlStr,
            cert: cert && cert.subject ? {
              subject: cert.subject,
              issuer: cert.issuer,
              subjectaltname: safeString(cert.subjectaltname),
              fingerprint: cert.fingerprint || cert.fingerprint256 || '',
            } : null,
          });
        });
      }
    );

    req.on('error', () => resolve({ ok: false, error: 'request error', url: urlStr }));
    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
      resolve({ ok: false, error: 'timeout', url: urlStr });
    });

    req.end();
  });
}

async function fetchWebSignals(host) {
  const candidates = [`https://${host}`, `http://${host}`];

  for (const candidate of candidates) {
    let current = candidate;
    for (let i = 0; i < 3; i++) {
      const first = await requestUrlForSignals(current);
      if (!first.ok) break;

      if (first.location && /^https?:/i.test(first.location)) {
        current = first.location;
        continue;
      }

      return {
        ok: true,
        statusCode: first.statusCode,
        protocol: first.protocol,
        url: first.url,
        headers: first.headers,
        cert: first.cert,
        location: first.location,
        redirected: i > 0,
      };
    }
  }

  return {
    ok: false,
    error: 'could not fetch website headers',
    redirected: false,
  };
}

function probeIpAgainstDomain(ip, domain, protocol = 'https') {
  const targetProtocol = protocol === 'http' ? 'http:' : 'https:';
  const transport = targetProtocol === 'https:' ? https : require('http');
  const port = targetProtocol === 'https:' ? 443 : 80;
  const normalizedIp = safeString(ip);

  return new Promise((resolve) => {
    let finished = false;
    const done = (payload) => {
      if (finished) return;
      finished = true;
      resolve(payload);
    };

    const req = transport.request(
      {
        method: 'GET',
        protocol: targetProtocol,
        hostname: normalizedIp,
        port,
        path: '/',
        timeout: PROBE_TIMEOUT_MS,
        headers: {
          'user-agent': USER_AGENT,
          'host': domain,
          'accept': '*/*',
        },
        servername: targetProtocol === 'https:' ? domain : undefined,
      },
      (res) => {
        const headers = {};
        for (const [name, value] of Object.entries(res.headers)) {
          headers[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : safeString(value);
        }

        const headerText = headersToText(headers);
        const cert = res.socket && typeof res.socket.getPeerCertificate === 'function' ? res.socket.getPeerCertificate(true) : null;
        const certDomainMatch = certMatchesDomain(cert, domain);
        const isEdgeLike = isEdgeLikeHeader(headerText);
        const statusCode = res.statusCode || 0;
        const server = headers.server || '';
        const layer = certDomainMatch && !isEdgeLike ? 'origin' : isEdgeLike ? 'edge' : 'unknown';

        res.resume();
        res.on('end', () => {
          done({
            ok: true,
            protocol: targetProtocol.replace(':', ''),
            ip: normalizedIp,
            statusCode,
            headerText,
            headers,
            cert: cert && cert.subject ? {
              subject: cert.subject,
              issuer: cert.issuer,
              subjectaltname: safeString(cert.subjectaltname),
              fingerprint: cert.fingerprint || cert.fingerprint256 || '',
            } : null,
            certDomainMatch,
            isEdgeLike,
            layer,
            isOriginLikely: !!(certDomainMatch && !isEdgeLike && statusCode >= 100),
            isEdgeLikely: isEdgeLike,
            server,
          });
        });
      }
    );

    req.on('error', () => done({ ok: false, protocol: targetProtocol.replace(':', ''), ip: normalizedIp, error: `${protocol} request error` }));
    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
      done({ ok: false, protocol: targetProtocol.replace(':', ''), ip: normalizedIp, error: `${protocol} timeout` });
    });

    req.end();
  });
}

async function probeIpDeep(ip, domain) {
  const httpsProbe = await probeIpAgainstDomain(ip, domain, 'https');
  if (httpsProbe.ok) return { ip: safeString(ip), attempts: [httpsProbe], best: httpsProbe, bestLayer: httpsProbe.layer, ok: true };

  const httpProbe = await probeIpAgainstDomain(ip, domain, 'http');
  if (httpProbe.ok) return { ip: safeString(ip), attempts: [httpsProbe, httpProbe], best: httpProbe, bestLayer: httpProbe.layer, ok: true };

  return {
    ip: safeString(ip),
    attempts: [httpsProbe, httpProbe],
    best: null,
    bestLayer: 'unknown',
    ok: false,
  };
}

function evaluateProviders(context) {
  const outputs = [];

  for (const provider of PROVIDER_RULES) {
    const result = {
      id: provider.id,
      name: provider.name,
      category: provider.category,
      score: 0,
      evidence: [],
      confidence: 'low',
    };

    const addEvidence = (source, sourceText, key, valueOverride) => {
      const matches = collectTextHits(sourceText, provider.signals?.[key] || []);
      const bonus = valueOverride ? 1 : 0;
      const all = unique(matches.concat(valueOverride ? [valueOverride] : []));
      if (all.length === 0) return;

      const weight = provider.weights?.[key] || 15;
      result.score += all.length > 0 ? weight : 0;

      for (const hit of all) {
        result.evidence.push({
          source,
          hit,
          sourceWeight: weight,
          detail: safeString(sourceText).slice(0, 180),
        });
      }

      if (bonus && safeString(valueOverride)) {
        result.score += 8;
        result.evidence.push({
          source: `${source}-extra`,
          hit: valueOverride,
          sourceWeight: Math.max(8, Math.floor(weight / 2)),
          detail: safeString(sourceText).slice(0, 180),
        });
      }
    };

    addEvidence('dns-cname', context.cnameText, 'cname');
    addEvidence('dns-ns', context.nsText, 'ns');
    addEvidence('dns-txt', context.txtText, 'txt');
    addEvidence('dns-ptr', context.ptrText, 'ptr');

    // org/ip/asn/context signals
    addEvidence('ip-org', context.ipOrgText, 'org');
    addEvidence('ip-org', context.ipOrgText, 'ip');

    const asnSet = parseAsnSet(context.ipAsnText.split(' | '));
    if (provider.asn && provider.asn.length > 0) {
      const hasMatch = [...asnSet].some((asn) => provider.asn.includes(asn));
      if (hasMatch) {
        result.score += provider.weights?.asn || 45;
        for (const asn of asnSet) {
          if (provider.asn.includes(asn)) {
            result.evidence.push({
              source: 'ip-asn',
              hit: `ASN ${asn}`,
              sourceWeight: provider.weights?.asn || 45,
              detail: context.ipAsnText,
            });
          }
        }
      }
    }

    if (context.headerText) addEvidence('http-header', context.headerText, 'headers');
    if (context.certText) {
      const certMatches = collectTextHits(context.certText, provider.signals?.cert || []);
      if (certMatches.length) {
        result.score += provider.weights?.cert || 20;
        for (const hit of certMatches) {
          result.evidence.push({
            source: 'tls-certificate',
            hit,
            sourceWeight: provider.weights?.cert || 20,
            detail: context.certText.slice(0, 180),
          });
        }
      }
    }

    if (context.probeText) {
      const probeMatches = collectTextHits(context.probeText, provider.signals?.probe || []);
      if (probeMatches.length) {
        result.score += provider.weights?.probe || 20;
        for (const hit of probeMatches) {
          result.evidence.push({
            source: 'ip-probe',
            hit,
            sourceWeight: provider.weights?.probe || 20,
            detail: context.probeText.slice(0, 180),
          });
        }
      }
    }

    if (result.score > 0) {
      if (result.score >= 130) result.confidence = 'high';
      else if (result.score >= 85) result.confidence = 'medium';
      else if (result.score >= 45) result.confidence = 'low-medium';
      else result.confidence = 'low';

      outputs.push({
        ...result,
        evidence: uniqueBySource(result.evidence).sort((a, b) => b.sourceWeight - a.sourceWeight),
      });
    }
  }

  return outputs.sort((a, b) => b.score - a.score);
}

function buildHostingCandidates(ipInsights, rankedProviders) {
  const providerNames = new Set(rankedProviders.map((p) => p.name));

  const candidates = ipInsights
    .map((item) => {
      const probe = item.probe || {};
      const best = probe.best || {};
      const asn = item.meta?.asn || '';

      let score = 0;
      if (!item.meta.error) score += 30;
      if (best.isOriginLikely) score += 35;
      if (best.certDomainMatch) score += 20;
      if (best.layer === 'origin') score += 15;
      if (item.meta.org && hasCloudTerms(item.meta.org)) score += 10;
      if (asn && providerNames.size > 0) score += 8;
      if (best.server) score += 4;

      return {
        ip: item.ip,
        layer: probe.bestLayer || (probe.ok ? 'unknown' : 'offline'),
        score,
        statusCode: best.statusCode || null,
        protocol: best.protocol || null,
        server: best.server || null,
        certDomainMatch: !!best.certDomainMatch,
        asn,
        org: item.meta.org || null,
      };
    })
    .sort((a, b) => b.score - a.score);

  const likely = candidates.find((entry) => entry.layer === 'origin') || candidates[0] || null;

  return {
    candidates,
    likelyOriginIp: likely?.layer === 'origin' ? likely.ip : null,
    likelyOriginHint: likely
      ? {
        ip: likely.ip,
        layer: likely.layer,
        asn: likely.asn || null,
        org: likely.org || null,
      }
      : null,
    confidence: likely && likely.score >= 55 ? 'medium' : 'low',
    probed: ipInsights.filter((i) => i.probe && i.probe.ok).length,
  };
}

function classify(context, rankedProviders, hosting) {
  const edge = rankedProviders.filter((r) => r.category === 'edge');
  const platform = rankedProviders.filter((r) => r.category === 'platform');

  const top = rankedProviders[0] || null;
  const topEdge = edge[0] || null;
  const topPlatform = platform[0] || null;
  const directOrigin = hosting?.candidates?.find((item) => item.layer === 'origin');

  if (directOrigin) {
    return {
      conclusion: `Có tín hiệu trực tiếp chỉ rõ IP ${directOrigin.ip} là origin (TLS không biểu hiện edge CDN rõ ràng).`,
      likelyOrigin: directOrigin.ip,
      likelyLayers: {
        edge: topEdge ? topEdge.name : 'Không rõ',
        originHint: directOrigin.ip,
      },
      confidence: directOrigin.score >= 55 ? 'medium' : 'low',
      directSignal: directOrigin,
    };
  }

  if (top && top.score >= 30) {
    if (top.category === 'edge' && topPlatform) {
      return {
        conclusion: `${top.name} nổi bật trong DNS/headers, nhiều khả năng là lớp CDN/WAF.`,
        likelyOrigin: topPlatform.name || 'Chưa đủ bằng chứng',
        likelyLayers: {
          edge: topEdge ? topEdge.name : top.name,
          originHint: topPlatform ? topPlatform.name : 'Chưa rõ',
        },
        confidence: top.confidence || 'low',
      };
    }

    return {
      conclusion: `${top.name} có dấu hiệu mạnh theo các tín hiệu quan sát`,
      likelyOrigin: top.name,
      likelyLayers: {
        edge: topEdge ? topEdge.name : 'Không rõ',
        originHint: top.name,
      },
      confidence: top.confidence || 'low',
    };
  }

  if (context.orgSamples.length && context.orgSamples.some((org) => !hasCloudTerms(org))) {
    const detected = context.orgSamples.find((org) => !hasCloudTerms(org));
    return {
      conclusion: 'Có dấu hiệu sử dụng nền tảng/hệ thống nội bộ hoặc ít dấu hiệu cloud public.',
      likelyOrigin: detected || 'Không rõ',
      likelyLayers: {
        edge: 'Không rõ',
        originHint: detected || 'Không rõ',
      },
      confidence: 'low',
    };
  }

  return {
    conclusion: 'Không nhận diện được cloud provider rõ ràng từ nguồn thu thập.',
    likelyOrigin: 'Không xác định',
    likelyLayers: {
      edge: 'Không rõ',
      originHint: 'Không rõ',
    },
    confidence: 'low',
  };
}

function buildDebugContextForScoring(hostname, dnsResult, ipInsights, webSignals) {
  const probeText = ipInsights
    .map((item) => {
      const p = item.probe?.best || {};
      if (!p.ok) return '';
      return `${item.ip} ${p.protocol || ''} ${p.statusCode || ''} ${p.server || ''} ${p.certDomainMatch ? 'cert-match' : ''}`;
    })
    .filter(Boolean)
    .join(' | ');

  return {
    cnameText: unique([hostname, ...dnsResult.cnameChain]).join(' '),
    nsText: joinList(dnsResult.ns),
    txtText: joinList(dnsResult.txt),
    ptrText: joinList(ipInsights.flatMap((i) => i.ptr)),
    ipOrgText: joinList(ipInsights.map((i) => i.meta?.org || i.meta?.error || '')),
    ipAsnText: joinList(ipInsights.map((i) => i.meta?.asn || '')),
    orgSamples: unique(ipInsights.map((i) => i.meta?.org || '').filter(Boolean)),
    headerText: webSignals?.headers
      ? Object.entries(webSignals.headers).map(([key, value]) => `${key}: ${value}`).join(' | ')
      : '',
    certText: webSignals?.cert
      ? [
          webSignals.cert.subject?.CN,
          webSignals.cert.subject?.O,
          webSignals.cert.issuer?.CN,
          webSignals.cert.issuer?.O,
        ]
          .filter(Boolean)
          .join(' ')
      : '',
    probeText,
  };
}

async function inspectDomain(rawDomain) {
  const domain = normalizeDomain(rawDomain);
  if (!domain) return { error: 'Domain không hợp lệ hoặc để trống.' };

  const domainPattern = /^([a-z0-9.-]+\.[a-z]{2,})(:[0-9]{1,5})?$/i;
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const v6 = /^[0-9a-f:]+$/i;

  if (!domainPattern.test(domain) && !v4.test(domain) && !v6.test(domain)) {
    return { error: 'Domain không đúng định dạng.' };
  }

  const dnsResult = await resolveDns(domain);
  const ips = unique([...dnsResult.a, ...dnsResult.aaaa]);

  const probeTargets = ips.slice(0, PROBE_IP_LIMIT);
  const probePromises = probeTargets.map((ip) => probeIpDeep(ip, domain));
  const directProbeResults = await Promise.all(probePromises);
  const probeMap = new Map(directProbeResults.map((r) => [r.ip, r]));

  const ipInsights = await Promise.all(
    ips.map(async (ip) => {
      let ptr = [];
      try {
        ptr = await dns.reverse(ip);
      } catch {
        ptr = [];
      }

      const meta = await fetchIpMeta(ip);
      const probe = probeMap.get(ip) || { ok: false, attempts: [], best: null, bestLayer: 'unprobed' };

      return {
        ip,
        ptr: unique(ptr),
        meta,
        probe,
      };
    })
  );

  const webSignals = await fetchWebSignals(domain);
  const scoringContext = buildDebugContextForScoring(domain, dnsResult, ipInsights, webSignals);
  const rankedProviders = evaluateProviders(scoringContext);
  const hosting = buildHostingCandidates(ipInsights, rankedProviders);
  const classification = classify(scoringContext, rankedProviders, hosting);

  return {
    input: rawDomain,
    domain,
    timestamp: new Date().toISOString(),
    dns: dnsResult,
    ips,
    ipInsights: ipInsights.map((item) => ({
      ip: item.ip,
      ptr: item.ptr,
      meta: item.meta.error
        ? { ip: item.ip, error: item.meta.error }
        : {
          ip: item.meta.ip,
          city: item.meta.city,
          region: item.meta.region,
          country: item.meta.country,
          org: item.meta.org,
          asn: item.meta.asn,
        },
      probe: {
        ok: item.probe.ok,
        bestLayer: item.probe.bestLayer || 'offline',
        bestStatus: item.probe.best?.statusCode || null,
        bestProtocol: item.probe.best?.protocol || null,
        certDomainMatch: !!item.probe.best?.certDomainMatch,
        isOriginLikely: !!item.probe.best?.isOriginLikely,
        server: item.probe.best?.server || null,
      },
    })),
    cloudHints: {
      providers: rankedProviders,
      byCname: unique(dnsResult.cnameChain).map((hostname) => ({ hostname })),
      scores: rankedProviders.map(({ id, name, score }) => ({ id, name, score })),
      classification,
      confidence: classification?.confidence || rankedProviders[0]?.confidence || 'low',
      conclusion: classification.conclusion,
      byConfidence: rankedProviders.reduce((acc, item) => {
        acc[item.confidence] = (acc[item.confidence] || 0) + 1;
        return acc;
      }, {}),
    },
    hosting,
    hostSignals: {
      protocol: webSignals.protocol || null,
      statusCode: webSignals.statusCode || null,
      finalUrl: webSignals.url || domain,
      redirected: webSignals.redirected || false,
      redirectLocation: webSignals.location || null,
      tls: webSignals.cert || null,
      headers: webSignals.ok
        ? webSignals.headers
        : {
          error: webSignals.error || 'no-response',
        },
      headerSample: webSignals.ok && webSignals.headers
        ? Object.keys(webSignals.headers)
            .slice(0, 12)
            .reduce((acc, key) => {
              acc[key] = webSignals.headers[key];
              return acc;
            }, {})
        : {},
    },
    note: 'Dữ liệu được thu thập trực tiếp DNS + HTTP + TLS + probe trực tiếp đến IP với Host header (ước lượng origin/CDN).',
  };
}

function sendJson(res, code, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(body);
}

function serveStatic(req, res) {
  const pathname = new URL(req.url, `http://localhost:${PORT}`).pathname;
  const target = path.join(PUBLIC_DIR, pathname === '/' ? 'index.html' : pathname);
  const normalized = path.normalize(target);

  if (!normalized.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.readFile(normalized, (err, data) => {
    if (err) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }

    const ext = path.extname(normalized).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'text/plain; charset=utf-8';
    res.writeHead(200, { 'Content-Type': contentType });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url || '', `http://localhost:${PORT}`);

  if (urlObj.pathname === '/api/inspect' && req.method === 'GET') {
    const domain = urlObj.searchParams.get('domain') || '';
    const result = await inspectDomain(domain);

    if (result.error) return sendJson(res, 400, result);
    return sendJson(res, 200, result);
  }

  if (req.method === 'GET') {
    return serveStatic(req, res);
  }

  res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Method Not Allowed');
});

server.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
