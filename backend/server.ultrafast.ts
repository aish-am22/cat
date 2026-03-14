import express from "express";
import cors from "cors";
import puppeteer from "puppeteer";
import nodemailer from "nodemailer";
import pLimit from "p-limit";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json({ limit: "50mb" }));

const PORT = 3001;

// ----------------------
// Helpers
// ----------------------
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const sseSend = (res: express.Response, payload: any) => {
  res.write(`data: ${JSON.stringify(payload)}\n\n`);
};

const applyFastRequestInterception = async (page: any) => {
  await page.setRequestInterception(true);
  page.on("request", (req: any) => {
    const type = req.resourceType();
    if (["image", "media", "font"].includes(type)) return req.abort();
    return req.continue();
  });
};

const normalizeUrl = (href: string) => href.split("#")[0].split("?")[0];

// ----------------------
// ✅ ULTRA FAST SCAN ENDPOINT
// ----------------------
app.get("/api/scan", async (req: express.Request, res: express.Response) => {
  const rawUrl = req.query.url as string;
  const depth = (req.query.depth as "lite" | "medium" | "deep" | "enterprise") || "lite";

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders();

  if (!rawUrl) {
    sseSend(res, { type: "error", message: "URL is required" });
    return res.end();
  }

  const url = decodeURIComponent(rawUrl);

  try {
    new URL(url);
  } catch {
    sseSend(res, { type: "error", message: `Invalid URL: ${url}` });
    return res.end();
  }

  const depthLimits = { lite: 10, medium: 50, deep: 100, enterprise: 500 };
  const maxPages = depthLimits[depth];

  // ✅ High speed concurrency
  const concurrency = depth === "enterprise" ? 8 : depth === "deep" ? 6 : depth === "medium" ? 5 : 4;
  const limit = pLimit(concurrency);

  sseSend(res, {
    type: "log",
    message: `⚡ ULTRA FAST scan started: ${url} | depth=${depth} | maxPages=${maxPages} | concurrency=${concurrency}`,
  });

  let browser: any = null;

  try {
    browser = await puppeteer.launch({
      headless: true,
      args: ["--no-sandbox", "--disable-setuid-sandbox"],
    });

    const context = await browser.createBrowserContext();

    const rootUrl = new URL(url);
    const mainDomain = rootUrl.hostname.split(".").slice(-2).join(".");

    // ---- scan state ----
    const visited = new Set<string>();
    const queue: string[] = [url];

    // ✅ aggregated evidence
    const cookiesMap = new Map<string, any>();
    const reqMap = new Map<string, any>();
    const storageMap = new Map<string, any>();

    let consentBannerFound = false;
    let cookiePolicyDetected = false;
    let cmpProvider = "Unknown";

    // ----------------------
    // Page scan (FAST MODE)
    // ----------------------
    const scanPageFast = async (targetUrl: string, isHomepage: boolean) => {
      const page = await context.newPage();
      try {
        await applyFastRequestInterception(page);

        await page.setUserAgent(
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
        );
        await page.setViewport({ width: 1366, height: 768 });

        await page.goto(targetUrl, {
          waitUntil: "domcontentloaded",
          timeout: 15000,
        });

        await sleep(isHomepage ? 1200 : 700);

        // ✅ Minimal banner/policy check (homepage only)
        if (isHomepage) {
          try {
            const checks = await page.evaluate(() => {
              const text = document.body?.innerText?.toLowerCase() || "";
              const bannerHit =
                text.includes("cookie") ||
                text.includes("consent") ||
                text.includes("privacy") ||
                text.includes("accept") ||
                text.includes("reject");

              const links = Array.from(document.querySelectorAll("a[href]"))
                .map((a) => (a as HTMLAnchorElement).href.toLowerCase())
                .join(" ");

              const policyHit =
                links.includes("privacy") ||
                links.includes("cookie-policy") ||
                links.includes("cookie") ||
                links.includes("gdpr");

              return { bannerHit, policyHit };
            });

            consentBannerFound = !!checks.bannerHit;
            cookiePolicyDetected = !!checks.policyHit;
          } catch {}
        }

        // ✅ Collect cookies
        try {
          const cookies = await page.cookies();
          for (const c of cookies) {
            const key = `${c.name}|${c.domain}|${c.path}`;
            if (!cookiesMap.has(key)) cookiesMap.set(key, { ...c, sources: new Set<string>() });
            cookiesMap.get(key).sources.add(targetUrl);
          }
        } catch {}

        // ✅ Collect scripts (tracker heuristic)
        try {
          const scripts = await page.evaluate(() => {
            return Array.from(document.querySelectorAll("script[src]"))
              .map((s) => (s as HTMLScriptElement).src)
              .filter(Boolean);
          });

          for (const src of scripts) {
            const key = src;
            if (!reqMap.has(key)) reqMap.set(key, { url: src, sources: new Set<string>() });
            reqMap.get(key).sources.add(targetUrl);
          }
        } catch {}

        // ✅ LocalStorage keys
        if (isHomepage || depth === "lite" || depth === "medium") {
          try {
            const ls = await page.evaluate(() => {
              const out: { key: string; value: string }[] = [];
              for (let i = 0; i < localStorage.length; i++) {
                const k = localStorage.key(i);
                if (!k) continue;
                out.push({ key: k, value: (localStorage.getItem(k) || "").slice(0, 200) });
              }
              return out;
            });

            for (const item of ls) {
              const key = item.key;
              if (!storageMap.has(key)) storageMap.set(key, { ...item, sources: new Set<string>() });
              storageMap.get(key).sources.add(targetUrl);
            }
          } catch {}
        }

        // ✅ Extract internal links
        if (queue.length < maxPages * 1.1) {
          try {
            const links = await page.evaluate((domain: string) => {
              const set = new Set<string>();
              document.querySelectorAll("a[href]").forEach((el) => {
                const a = el as HTMLAnchorElement;
                try {
                  const u = new URL(a.href, document.baseURI);
                  if (u.hostname.endsWith(domain)) {
                    set.add(u.href.split("#")[0].split("?")[0]);
                  }
                } catch {}
              });
              return Array.from(set);
            }, mainDomain);

            return links.map(normalizeUrl);
          } catch {
            return [];
          }
        }

        return [];
      } finally {
        await page.close();
      }
    };

    // ----------------------
    // Crawl + Scan (batch parallel)
    // ----------------------
    while (queue.length > 0 && visited.size < maxPages) {
      const batch: string[] = [];

      while (
        batch.length < concurrency &&
        queue.length > 0 &&
        visited.size + batch.length < maxPages
      ) {
        const next = queue.shift()!;
        if (!next) continue;
        if (visited.has(next)) continue;

        try {
          const u = new URL(next);
          if (!u.hostname.endsWith(mainDomain)) continue;
        } catch {
          continue;
        }

        visited.add(next);
        batch.push(next);
      }

      if (batch.length === 0) break;

      sseSend(res, {
        type: "log",
        message: `Scanning batch (${batch.length}) | Total scanned: ${visited.size}/${maxPages}`,
      });

      sseSend(res, {
        type: "progress",
        scanned: visited.size,
        total: maxPages,
      });

      // ✅ EARLY STOP
      if (visited.size > 35 && cookiesMap.size > 30 && reqMap.size > 20) {
        sseSend(res, { type: "log", message: "✅ Enough signals collected → stopping early for speed." });
        break;
      }

      const results = await Promise.all(
        batch.map((u, idx) =>
          limit(() => scanPageFast(u, visited.size === batch.length && idx === 0))
        )
      );

      results.flat().forEach((href) => {
        if (!visited.has(href) && queue.length < maxPages * 2) {
          queue.push(href);
        }
      });
    }

    // ----------------------
    // Final Result (UI Compatible)
    // ----------------------
    const finalResult = {
      uniqueCookies: Array.from(cookiesMap.values()).map((c: any) => ({
        key: `${c.name}|${c.domain}|${c.path}`,
        name: c.name || "Unknown",
        domain: c.domain || "Unknown",
        path: c.path || "/",
        value: c.value ?? "",
        expires: c.expires ?? -1,
        httpOnly: !!c.httpOnly,
        secure: !!c.secure,

        provider: c.domain || "Unknown",
        category: "Unknown",
        complianceStatus: "Unknown",
        remediation: "N/A",
        pagesFound: Array.from(c.sources ?? []),
        databaseClassification: "N/A",
        oneTrustClassification: "N/A",
        party: "Unknown",
        expiry: "N/A",
        purpose: "",
      })),

      uniqueTrackers: Array.from(reqMap.values()).map((r: any) => {
        let hostname = "unknown";
        try {
          hostname = new URL(r.url).hostname;
        } catch {}

        return {
          key: r.url || hostname,
          url: r.url || "Unknown",
          hostname,

          provider: hostname,
          category: "Unknown",
          complianceStatus: "Unknown",
          remediation: "N/A",
          pagesFound: Array.from(r.sources ?? []),
          databaseClassification: "N/A",
          oneTrustClassification: "N/A",
        };
      }),

      uniqueLocalStorage: Array.from(storageMap.values()).map((s: any) => ({
        storageKey: s.key || "Unknown",
        origin: s.origin || "N/A",
        value: s.value ?? "",

        key: s.key || "Unknown",
        provider: "LocalStorage",
        category: "Unknown",
        complianceStatus: "Unknown",
        remediation: "N/A",
        pagesFound: Array.from(s.sources ?? []),
        databaseClassification: "N/A",
        oneTrustClassification: "N/A",
        purpose: "",
      })),

      thirdPartyDomains: [],
      pages: Array.from(visited).map((u) => ({ url: u })),

      pagesScannedCount: visited.size,
      consentBannerDetected: consentBannerFound,
      cookiePolicyDetected,
      cmpProvider,

      googleConsentV2: {
        detected: false,
        status: "Not available in ultra-fast mode",
      },

      screenshotBase64: null,
    };

    sseSend(res, { type: "final", finalResult });
    return res.end();
  } catch (err: any) {
    console.error("[ULTRA FAST SCAN ERROR]", err);
    sseSend(res, { type: "error", message: "Scan failed in ultra-fast mode." });
    return res.end();
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
});

// ----------------------
// ✅ Email Report Endpoint (FIXED)
// ----------------------
app.post("/api/email-report", async (req: express.Request, res: express.Response) => {
  try {
    const { email, pdfData, fileName } = req.body;

    if (!email || !pdfData || !fileName) {
      return res.status(400).json({ error: "Email, PDF data and filename are required" });
    }

    console.log("📩 Email request received:", email);
    console.log("SMTP_USER:", process.env.SMTP_USER);
    console.log("SMTP_PASS exists:", !!process.env.SMTP_PASS);

    if (!process.env.SMTP_USER || !process.env.SMTP_PASS) {
      return res.status(500).json({
        success: false,
        error: "SMTP credentials missing. Please set SMTP_USER and SMTP_PASS in .env",
      });
    }

    // ✅ FIX: Gmail SMTP 587 (STARTTLS)
    const transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 587,
      secure: false, // ✅ must be false for 587
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
      tls: {
        rejectUnauthorized: false,
      },
    });

    // ✅ Ensure SMTP works before sending
    await transporter.verify();
    console.log("✅ SMTP LOGIN SUCCESS");

    const pdfBuffer = Buffer.from(pdfData, "base64");

    await transporter.sendMail({
      from: process.env.SMTP_USER,
      to: email,
      subject: "Cookie Care Scan Report ✅",
      text: "Attached is your Cookie Care scan report.",
      attachments: [
        {
          filename: fileName,
          content: pdfBuffer,
          contentType: "application/pdf",
        },
      ],
    });

    console.log("✅ Email sent successfully:", email);
    return res.json({ success: true, message: "Email sent successfully ✅" });
  } catch (err: any) {
    console.error("[EMAIL ERROR FULL]", err);
    return res.status(500).json({
      success: false,
      error: err?.message || "Failed to send email",
    });
  }
});

app.listen(PORT, () => {
  console.log(`⚡ ULTRA FAST server running on http://localhost:${PORT}`);
});
