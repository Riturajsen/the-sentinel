/**
 * The Sentinel — Audit Engine
 * Real security & SEO scanning
 */

const https = require('https');
const http = require('http');
const { URL } = require('url');
const cheerio = require('cheerio');

class AuditEngine {
  constructor(targetUrl) {
    this.url = targetUrl;
    this.parsed = new URL(targetUrl);
    this.results = {
      url: targetUrl,
      timestamp: new Date().toISOString(),
      score: { security: 0, seo: 0, performance: 0, overall: 0 },
      security: [],
      seo: [],
      performance: [],
      summary: { critical: 0, warnings: 0, passed: 0 }
    };
    this.html = '';
    this.headers = {};
  }

  // Fetch page
  async fetch() {
    return new Promise((resolve, reject) => {
      const client = this.parsed.protocol === 'https:' ? https : http;
      const req = client.get(this.url, {
        timeout: 15000,
        rejectUnauthorized: false,
        headers: {
          'User-Agent': 'TheSentinel-Audit/1.0',
          'Accept': 'text/html,application/xhtml+xml'
        }
      }, (res) => {
        this.headers = res.headers;
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
          this.html = body;
          this.statusCode = res.statusCode;
          resolve();
        });
      });
      req.on('error', reject);
      req.on('timeout', () => { req.destroy(); reject(new Error('Request timed out')); });
    });
  }

  // === SECURITY CHECKS ===

  checkSecurityHeaders() {
    const checks = [
      {
        header: 'strict-transport-security',
        name: 'HSTS',
        severity: 'critical',
        desc: 'Enforces HTTPS connections'
      },
      {
        header: 'x-content-type-options',
        name: 'X-Content-Type-Options',
        severity: 'warning',
        desc: 'Prevents MIME-type sniffing'
      },
      {
        header: 'x-frame-options',
        name: 'X-Frame-Options',
        severity: 'warning',
        desc: 'Prevents clickjacking attacks'
      },
      {
        header: 'content-security-policy',
        name: 'CSP',
        severity: 'critical',
        desc: 'Controls resource loading policies'
      },
      {
        header: 'x-xss-protection',
        name: 'X-XSS-Protection',
        severity: 'warning',
        desc: 'Legacy XSS filter (still recommended)'
      },
      {
        header: 'referrer-policy',
        name: 'Referrer-Policy',
        severity: 'info',
        desc: 'Controls referrer information leakage'
      },
      {
        header: 'permissions-policy',
        name: 'Permissions-Policy',
        severity: 'info',
        desc: 'Controls browser feature access'
      }
    ];

    for (const check of checks) {
      const value = this.headers[check.header];
      if (value) {
        this.results.security.push({
          name: check.name,
          status: 'pass',
          severity: 'pass',
          value: value,
          desc: check.desc
        });
        this.results.summary.passed++;
      } else {
        this.results.security.push({
          name: check.name,
          status: 'fail',
          severity: check.severity,
          value: null,
          desc: check.desc
        });
        if (check.severity === 'critical') this.results.summary.critical++;
        else this.results.summary.warnings++;
      }
    }
  }

  checkSSL() {
    const isHTTPS = this.parsed.protocol === 'https:';
    this.results.security.push({
      name: 'HTTPS',
      status: isHTTPS ? 'pass' : 'fail',
      severity: isHTTPS ? 'pass' : 'critical',
      value: isHTTPS ? 'Enabled' : 'Not using HTTPS',
      desc: 'Encrypted connection to server'
    });
    if (isHTTPS) this.results.summary.passed++;
    else this.results.summary.critical++;
  }

  checkServerLeakage() {
    const server = this.headers['server'] || '';
    const poweredBy = this.headers['x-powered-by'] || '';
    const leaks = [];

    if (server && /\d+\.\d+/.test(server)) {
      leaks.push(`Server version exposed: ${server}`);
    }
    if (poweredBy) {
      leaks.push(`Technology exposed: ${poweredBy}`);
    }

    if (leaks.length === 0) {
      this.results.security.push({
        name: 'Server Info Leakage',
        status: 'pass',
        severity: 'pass',
        value: 'No server/version info exposed',
        desc: 'Prevents fingerprinting attacks'
      });
      this.results.summary.passed++;
    } else {
      this.results.security.push({
        name: 'Server Info Leakage',
        status: 'fail',
        severity: 'warning',
        value: leaks.join('; '),
        desc: 'Server information exposed to attackers'
      });
      this.results.summary.warnings++;
    }
  }

  checkCookies() {
    const cookies = this.headers['set-cookie'] || [];
    const cookieStr = Array.isArray(cookies) ? cookies.join('; ') : cookies;
    const issues = [];

    if (cookieStr && !cookieStr.includes('Secure')) {
      issues.push('Missing Secure flag');
    }
    if (cookieStr && !cookieStr.includes('HttpOnly')) {
      issues.push('Missing HttpOnly flag');
    }
    if (cookieStr && !cookieStr.includes('SameSite')) {
      issues.push('Missing SameSite attribute');
    }

    if (!cookieStr) {
      this.results.security.push({
        name: 'Cookie Security',
        status: 'pass',
        severity: 'pass',
        value: 'No cookies detected',
        desc: 'Cookie security configuration'
      });
      this.results.summary.passed++;
    } else if (issues.length === 0) {
      this.results.security.push({
        name: 'Cookie Security',
        status: 'pass',
        severity: 'pass',
        value: 'Cookies properly configured',
        desc: 'Cookie security configuration'
      });
      this.results.summary.passed++;
    } else {
      this.results.security.push({
        name: 'Cookie Security',
        status: 'fail',
        severity: 'warning',
        value: issues.join('; '),
        desc: 'Cookie security configuration'
      });
      this.results.summary.warnings++;
    }
  }

  // === SEO CHECKS ===

  checkMetaTags() {
    const $ = cheerio.load(this.html);
    const issues = [];

    const title = $('title').text().trim();
    if (!title) issues.push('Missing title tag');
    else if (title.length > 60) issues.push(`Title too long (${title.length} chars, recommended <60)`);
    else if (title.length < 20) issues.push(`Title too short (${title.length} chars)`);

    const desc = $('meta[name="description"]').attr('content');
    if (!desc) issues.push('Missing meta description');
    else if (desc.length > 160) issues.push(`Description too long (${desc.length} chars)`);

    const viewport = $('meta[name="viewport"]').attr('content');
    if (!viewport) issues.push('Missing viewport meta tag');

    const canonical = $('link[rel="canonical"]').attr('href');
    if (!canonical) issues.push('Missing canonical URL');

    if (issues.length === 0) {
      this.results.seo.push({
        name: 'Meta Tags',
        status: 'pass',
        value: `Title: "${title.substring(0, 40)}..." | Desc: ${desc?.substring(0, 50)}...`,
        desc: 'Core meta tags present'
      });
      this.results.summary.passed++;
    } else {
      this.results.seo.push({
        name: 'Meta Tags',
        status: issues.length > 2 ? 'fail' : 'warn',
        value: issues.join('; '),
        desc: 'Core meta tag checks'
      });
      if (issues.length > 2) this.results.summary.critical++;
      else this.results.summary.warnings++;
    }
  }

  checkHeadings() {
    const $ = cheerio.load(this.html);
    const h1s = $('h1').length;
    const hasH1 = h1s === 1;
    const hasH2 = $('h2').length > 0;

    this.results.seo.push({
      name: 'Heading Structure',
      status: hasH1 && hasH2 ? 'pass' : 'warn',
      value: hasH1 ? `H1: ${h1s}, H2: ${$('h2').length}` : 'Missing or multiple H1 tags',
      desc: 'Proper heading hierarchy for SEO'
    });
    if (hasH1 && hasH2) this.results.summary.passed++;
    else this.results.summary.warnings++;
  }

  checkImages() {
    const $ = cheerio.load(this.html);
    const imgs = $('img');
    let missing = 0;
    imgs.each((i, el) => {
      if (!$(el).attr('alt')) missing++;
    });

    this.results.seo.push({
      name: 'Image Alt Text',
      status: missing === 0 ? 'pass' : 'warn',
      value: missing > 0 ? `${missing}/${imgs.length} images missing alt text` : `All ${imgs.length} images have alt text`,
      desc: 'Accessibility and SEO image optimization'
    });
    if (missing === 0) this.results.summary.passed++;
    else this.results.summary.warnings++;
  }

  checkStructuredData() {
    const hasJsonLd = this.html.includes('application/ld+json');
    const hasMicrodata = this.html.includes('itemtype');
    const hasOG = this.html.includes('og:title');

    const features = [];
    if (hasJsonLd) features.push('JSON-LD');
    if (hasMicrodata) features.push('Microdata');
    if (hasOG) features.push('Open Graph');

    this.results.seo.push({
      name: 'Structured Data',
      status: features.length > 0 ? 'pass' : 'warn',
      value: features.length > 0 ? features.join(', ') : 'No structured data detected',
      desc: 'Rich snippets and social sharing support'
    });
    if (features.length > 0) this.results.summary.passed++;
    else this.results.summary.warnings++;
  }

  // === PERFORMANCE CHECKS ===

  checkPageSize() {
    const sizeKB = Buffer.byteLength(this.html, 'utf8') / 1024;
    this.results.performance.push({
      name: 'HTML Size',
      status: sizeKB < 100 ? 'pass' : sizeKB < 300 ? 'warn' : 'fail',
      value: `${sizeKB.toFixed(1)} KB`,
      desc: 'Initial HTML document size'
    });
    if (sizeKB < 100) this.results.summary.passed++;
    else this.results.summary.warnings++;
  }

  checkExternalResources() {
    const $ = cheerio.load(this.html);
    const scripts = $('script[src]').length;
    const styles = $('link[rel="stylesheet"]').length;
    const total = scripts + styles;

    this.results.performance.push({
      name: 'External Resources',
      status: total < 10 ? 'pass' : total < 20 ? 'warn' : 'fail',
      value: `${scripts} scripts, ${styles} stylesheets (${total} total)`,
      desc: 'Number of external resources affects load time'
    });
    if (total < 10) this.results.summary.passed++;
    else this.results.summary.warnings++;
  }

  // === RUN ALL ===

  async run() {
    await this.fetch();
    this.checkSSL();
    this.checkSecurityHeaders();
    this.checkServerLeakage();
    this.checkCookies();
    this.checkMetaTags();
    this.checkHeadings();
    this.checkImages();
    this.checkStructuredData();
    this.checkPageSize();
    this.checkExternalResources();

    // Calculate scores
    const secTotal = this.results.security.length;
    const secPass = this.results.security.filter(s => s.status === 'pass').length;
    this.results.score.security = Math.round((secPass / secTotal) * 100);

    const seoTotal = this.results.seo.length;
    const seoPass = this.results.seo.filter(s => s.status === 'pass').length;
    this.results.score.seo = Math.round((seoPass / seoTotal) * 100);

    const perfTotal = this.results.performance.length;
    const perfPass = this.results.performance.filter(s => s.status === 'pass').length;
    this.results.score.performance = Math.round((perfPass / perfTotal) * 100);

    this.results.score.overall = Math.round(
      (this.results.score.security * 0.5) +
      (this.results.score.seo * 0.3) +
      (this.results.score.performance * 0.2)
    );

    return this.results;
  }
}

module.exports = AuditEngine;
