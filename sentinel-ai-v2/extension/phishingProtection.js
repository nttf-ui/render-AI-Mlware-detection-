/**
 * Sentinel AI — Phishing Protection (Background Module)
 * Enhanced phishing detection heuristics and URL reputation helpers.
 * Loaded via importScripts() in the service worker.
 */

const SentinelPhishingProtection = {
  /**
   * Known phishing URL patterns (heuristic layer).
   */
  PHISHING_PATTERNS: [
    /login.*verify.*account/i,
    /secure.*update.*password/i,
    /confirm.*identity.*bank/i,
    /paypal.*\.(?!paypal\.com)/i,
    /apple.*id.*\.(?!apple\.com)/i,
    /microsoft.*account.*\.(?!microsoft\.com|live\.com)/i,
    /signin.*\.(?:tk|ml|ga|cf|gq|xyz|top|buzz|club)/i,
    /banking.*login.*\.(?!$)/i,
    /verify.*email.*\.(?:tk|ml|ga|cf|gq)/i,
    /account.*suspended/i,
    /security.*alert.*action/i,
  ],

  /**
   * Suspicious TLDs often associated with phishing.
   */
  SUSPICIOUS_TLDS: new Set([
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz",
    ".club", ".work", ".click", ".link", ".info", ".site", ".online",
    ".icu", ".vip", ".loan", ".win", ".bid", ".stream", ".racing",
    ".download", ".review", ".accountant", ".science", ".party",
  ]),

  /**
   * Run all phishing heuristic checks on a URL.
   * Returns a risk assessment object.
   */
  analyzeUrl(url) {
    if (!url || typeof url !== "string") return { suspicious: false, score: 0, reasons: [] };

    const reasons = [];
    let score = 0;

    try {
      const parsed = new URL(url);
      const host = parsed.hostname.toLowerCase();
      const path = parsed.pathname.toLowerCase();
      const fullUrl = url.toLowerCase();

      // 1. Check suspicious TLD
      const tld = "." + host.split(".").pop();
      if (this.SUSPICIOUS_TLDS.has(tld)) {
        score += 20;
        reasons.push(`Suspicious TLD: ${tld}`);
      }

      // 2. Check phishing URL patterns
      for (const pattern of this.PHISHING_PATTERNS) {
        if (pattern.test(fullUrl)) {
          score += 25;
          reasons.push("URL matches known phishing pattern");
          break;
        }
      }

      // 3. Check for IP address in hostname
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) {
        score += 30;
        reasons.push("IP address used instead of domain name");
      }

      // 4. Check for excessive subdomains (brand impersonation)
      const parts = host.split(".");
      if (parts.length > 4) {
        score += 15;
        reasons.push("Excessive subdomains detected");
      }

      // 5. Check for redirect abuse
      if (this.isRedirectAbuse(url)) {
        score += 20;
        reasons.push("URL contains redirect/tracking parameters");
      }

      // 6. Check for fake login indicators
      if (this.isFakeLoginUrl(url)) {
        score += 25;
        reasons.push("Fake login page indicators detected");
      }

      // 7. Check for homograph attacks (mixed scripts in domain)
      if (/xn--/.test(host)) {
        score += 15;
        reasons.push("Internationalized domain name (possible homograph attack)");
      }

      // 8. Check for suspicious path patterns
      if (/\/(wp-admin|wp-login|administrator|admin\/login)/i.test(path)) {
        score += 10;
        reasons.push("Administrative login path detected");
      }

      // 9. Long URL (often used to hide phishing)
      if (url.length > 200) {
        score += 10;
        reasons.push("Unusually long URL");
      }

      // 10. Check for data exfiltration parameters
      if (/[?&](password|passwd|pwd|ssn|credit|card|cvv|pin)=/i.test(url)) {
        score += 35;
        reasons.push("Sensitive data parameters in URL");
      }

      // 11. HTTP (no SSL) on a login-like page
      if (parsed.protocol === "http:" && /(login|signin|auth|password|verify)/i.test(fullUrl)) {
        score += 25;
        reasons.push("Login page without SSL encryption");
      }

      // 12. URL contains @ symbol (credential injection)
      if (parsed.href.includes("@") && !parsed.href.startsWith("mailto:")) {
        score += 20;
        reasons.push("URL contains @ symbol (possible credential injection)");
      }

    } catch {
      // Invalid URL
    }

    return {
      suspicious: score >= 25,
      high_risk: score >= 60,
      critical: score >= 80,
      score: Math.min(score, 100),
      reasons,
    };
  },

  /**
   * Check for redirect abuse patterns.
   */
  isRedirectAbuse(url) {
    const redirectParams = /[?&](redirect|redir|goto|return|next|url|link|target|dest|continue|callback)=/i;
    const multiRedirect = /(http[s]?:\/\/.*){2,}/i;
    return redirectParams.test(url) || multiRedirect.test(url);
  },

  /**
   * Check if URL looks like a fake login page.
   */
  isFakeLoginUrl(url) {
    try {
      const host = new URL(url).hostname.toLowerCase();
      const fakePatterns = [
        /login.*\d{2,}/i,
        /signin.*verify/i,
        /account.*update/i,
        /secure.*bank/i,
        /paypal.*confirm/i,
        /microsoft.*reset/i,
        /apple.*verify/i,
        /google.*security/i,
        /amazon.*verify/i,
        /netflix.*update/i,
      ];
      return fakePatterns.some((p) => p.test(host));
    } catch {
      return false;
    }
  },

  /**
   * Get the risk level string from a score.
   */
  getRiskLevel(score) {
    if (score >= 80) return "critical";
    if (score >= 60) return "high";
    if (score >= 40) return "moderate";
    if (score >= 25) return "low";
    return "safe";
  },
};
