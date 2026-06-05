/**
 * Sentinel AI — EasyList/EasyPrivacy Rule Generator
 * Converts EasyList and EasyPrivacy filter lists into Chrome declarativeNetRequest rules.
 *
 * Usage: node scripts/update_adblock_rules.js
 *
 * This generates extension/rules/easylist_easyprivacy.json
 * with up to 4500 static blocking rules (Chrome's limit is ~5000 for static).
 */

const https = require("https");
const fs = require("fs");
const path = require("path");

const LISTS = [
  {
    name: "EasyList",
    url: "https://easylist.to/easylist/easylist.txt",
    priority: 1,
  },
  {
    name: "EasyPrivacy",
    url: "https://easylist.to/easylist/easyprivacy.txt",
    priority: 2,
  },
];

const OUTPUT_FILE = path.join(
  __dirname,
  "..",
  "extension",
  "rules",
  "easylist_easyprivacy.json"
);

const MAX_RULES = 4500; // Chrome limit is ~5000, leave room for dynamic rules
const AD_RESOURCE_TYPES = [
  "script",
  "image",
  "stylesheet",
  "xmlhttprequest",
  "sub_frame",
  "media",
  "font",
  "ping",
  "other",
];

const FALLBACK_FILTERS = [
  "||doubleclick.net^",
  "||googlesyndication.com^",
  "||googleadservices.com^",
  "||adservice.google.com^",
  "||pagead2.googlesyndication.com^",
  "||securepubads.g.doubleclick.net^",
  "||googleads.g.doubleclick.net^",
  "||tpc.googlesyndication.com^",
  "||imasdk.googleapis.com^",
  "||adnxs.com^",
  "||pubmatic.com^",
  "||openx.net^",
  "||yieldmo.com^",
  "||amazon-adsystem.com^",
  "||rubiconproject.com^",
  "||casalemedia.com^",
  "||smartadserver.com^",
  "||indexexchange.com^",
  "||sharethrough.com^",
  "||media.net^",
  "||revcontent.com^",
  "||mgid.com^",
  "||propellerads.com^",
  "||popads.net^",
  "||popcash.net^",
  "||exoclick.com^",
  "||trafficjunky.com^",
  "||clickadu.com^",
  "||adsterra.com^",
  "||adf.ly^",
  "||adcash.com^",
  "||ad-maven.com^",
  "||admaven.com^",
  "||revenuehits.com^",
  "||moatads.com^",
  "||serving-sys.com^",
  "||smaato.net^",
  "||adcolony.com^",
  "||chartboost.com^",
  "||inmobi.com^",
  "||googletagmanager.com^",
  "||google-analytics.com^",
  "||analytics.google.com^",
  "||connect.facebook.net^",
  "||pixel.facebook.com^",
  "||facebook.net/tr^",
  "||analytics.tiktok.com^",
  "||analytics.twitter.com^",
  "||snap.licdn.com^",
  "||scorecardresearch.com^",
  "||taboola.com^",
  "||outbrain.com^",
  "||criteo.com^",
  "||hotjar.com^",
  "||fullstory.com^",
  "||mouseflow.com^",
  "||inspectlet.com^",
  "||clarity.ms^",
  "||smartlook.com^",
  "||logrocket.com^",
  "||segment.io^",
  "||segment.com^",
  "||mixpanel.com^",
  "||amplitude.com^",
  "||heapanalytics.com^",
  "||pendo.io^",
  "||newrelic.com^",
  "||nr-data.net^",
  "||sentry.io^",
  "||fingerprintjs.com^",
  "||cdn.fpjs.io^",
  "||datadome.co^",
  "||perimeterx.net^",
  "||demdex.net^",
  "||omtrdc.net^",
  "||2o7.net^",
  "||bluekai.com^",
  "||krxd.net^",
  "||exelator.com^",
  "||quantserve.com^",
  "||adsrvr.org^",
  "||youtube.com/pagead/",
  "||youtube.com/api/stats/ads",
  "||youtube.com/api/stats/atr",
  "||youtube.com/ptracking",
  "||youtube.com/get_midroll_info",
  "||youtube.com/youtubei/v1/player/ad_break",
  "||youtubei.googleapis.com/youtubei/v1/player/ad_break",
].map((urlFilter) => ({ urlFilter }));

function fetchList(url) {
  return new Promise((resolve, reject) => {
    console.log(`  Fetching: ${url}`);
    const req = https.get(url, { timeout: 30000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return fetchList(res.headers.location).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
      }
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve(Buffer.concat(chunks).toString("utf-8")));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy();
      reject(new Error(`Timeout fetching ${url}`));
    });
  });
}

function parseFilters(text) {
  const filters = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    // Skip comments, empty lines, element hiding rules, exceptions
    if (!line || line.startsWith("!") || line.startsWith("[")) continue;
    if (line.includes("##") || line.includes("#@#") || line.includes("#?#")) continue;
    if (line.startsWith("@@")) continue; // exceptions
    if (line.includes("$popup") || line.includes("$document")) continue; // special

    // Extract domain pattern
    let pattern = line;
    let options = "";

    const dollarIdx = line.indexOf("$");
    if (dollarIdx > 0) {
      pattern = line.substring(0, dollarIdx);
      options = line.substring(dollarIdx + 1);
    }

    // Skip complex patterns we can't easily convert
    if (pattern.includes("##") || pattern.includes("#@#")) continue;

    // Convert to urlFilter format
    let urlFilter = pattern
      .replace(/^\|\|/, "||") // domain anchor
      .replace(/\^$/, "")    // separator at end
      .replace(/\^/, "/")    // separator
      .replace(/\*{2,}/g, "*"); // collapse multiple wildcards

    if (!urlFilter || urlFilter === "*" || urlFilter.length < 4) continue;
    if (urlFilter.length > 200) continue; // Too long

    // Extract resource types from options
    let resourceTypes = null;
    if (options) {
      const types = [];
      if (options.includes("script")) types.push("script");
      if (options.includes("image")) types.push("image");
      if (options.includes("stylesheet")) types.push("stylesheet");
      if (options.includes("xmlhttprequest")) types.push("xmlhttprequest");
      if (options.includes("subdocument") || options.includes("sub_frame")) types.push("sub_frame");
      if (options.includes("media")) types.push("media");
      if (options.includes("font")) types.push("font");
      if (options.includes("ping")) types.push("ping");
      if (options.includes("websocket")) types.push("websocket");
      if (types.length > 0) resourceTypes = types;
    }

    filters.push({ urlFilter, resourceTypes });
  }
  return filters;
}

function buildRules(allFilters) {
  const seen = new Set();
  const rules = [];
  let id = 20000; // Start at 20000 to avoid conflicts with dynamic rules

  for (const filter of allFilters) {
    if (rules.length >= MAX_RULES) break;

    const key = filter.urlFilter;
    if (seen.has(key)) continue;
    seen.add(key);

    const rule = {
      id: id++,
      priority: 1,
      action: { type: "block" },
      condition: {
        urlFilter: filter.urlFilter,
        resourceTypes: filter.resourceTypes || AD_RESOURCE_TYPES,
      },
    };

    rules.push(rule);
  }

  return rules;
}

async function main() {
  console.log("═══════════════════════════════════════════════════════");
  console.log("  Sentinel AI — EasyList/EasyPrivacy Rule Generator");
  console.log("═══════════════════════════════════════════════════════\n");

  let allFilters = [];

  if (process.env.SENTINEL_USE_FALLBACK_RULES === "1") {
    allFilters = FALLBACK_FILTERS;
  }

  for (const list of allFilters.length ? [] : LISTS) {
    try {
      console.log(`📥 Downloading ${list.name}...`);
      const text = await fetchList(list.url);
      const filters = parseFilters(text);
      console.log(`  ✓ Parsed ${filters.length} filters from ${list.name}`);
      allFilters.push(...filters);
    } catch (err) {
      console.error(`  ✘ Failed to fetch ${list.name}: ${err.message}`);
    }
  }

  if (allFilters.length === 0) {
    console.warn("\nNo remote filters parsed. Using bundled Sentinel AI fallback ad/tracker rules.");
    allFilters = FALLBACK_FILTERS;
  }

  if (allFilters.length === 0) {
    console.error("\n❌ No filters parsed. Check your internet connection.");
    process.exit(1);
  }

  console.log(`\n📊 Total filters parsed: ${allFilters.length}`);
  console.log(`📦 Building rules (max ${MAX_RULES})...`);

  const rules = buildRules(allFilters);

  // Write output
  const dir = path.dirname(OUTPUT_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(OUTPUT_FILE, JSON.stringify(rules, null, 2));

  console.log(`\n✅ Generated ${rules.length} rules`);
  console.log(`📁 Output: ${OUTPUT_FILE}`);
  console.log(`\n💡 Reload the extension in chrome://extensions to apply.`);
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
