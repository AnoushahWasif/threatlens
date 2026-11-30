import { mkdir } from "node:fs/promises";

import { expect, test, type Page } from "@playwright/test";

// Records the README screenshots from the real app: same local setup as the journey test,
// real OSV/EPSS/KEV answers, no AI key. Only runs when asked:
//   DEMO=1 pnpm exec playwright test demo
// then `uv run --with pillow python scripts/make_demo_gif.py` from the repo root.
test.skip(!process.env.DEMO, "records screenshots; run with DEMO=1");

const OUT = "../../docs/screenshots";

// Old pins with well-known advisories, so the table has something to rank.
const REQUIREMENTS = [
  "django==3.2.0",
  "jinja2==2.10",
  "pyyaml==5.3",
  "requests==2.19.0",
  "urllib3==1.24.1",
  "werkzeug==2.2.2",
  "pillow==8.1.0",
].join("\n");

const ARCHITECTURE =
  "A Next.js site on CloudFront calls a FastAPI API on Lambda. Users sign in with Cognito. " +
  "Projects live in DynamoDB and uploaded lockfiles in S3; a worker scans them from SQS.";

const THREATS = [
  {
    category: "spoofing",
    title: "Stolen session token replayed",
    how: "A token copied from a laptop is used from another machine until it expires.",
    fix: "Short-lived access tokens, refresh token revoked on sign-out.",
  },
  {
    category: "denial_of_service",
    title: "Malicious lockfile exhausts the worker",
    how: "An upload with millions of entries keeps the scan Lambda busy and runs up cost.",
    fix: "1 MB upload cap, entry limit in the parser, 10 scans per user per hour.",
  },
];

let step = 0;
async function shot(page: Page, name: string) {
  step += 1;
  await page.screenshot({ path: `${OUT}/demo-${String(step).padStart(2, "0")}-${name}.png` });
}

test("record the demo screenshots", async ({ page }) => {
  test.setTimeout(180_000);
  await mkdir(OUT, { recursive: true });
  await page.setViewportSize({ width: 1280, height: 800 });

  await page.goto("/sign-in");
  await page.getByLabel("Username").fill("demo");
  await shot(page, "sign-in");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL("/");

  // Projects have no form in the web app, so this one is made through the API.
  const auth = await page.request.post("/api/dev/token", { data: { username: "demo" } });
  const token = (await auth.json()).access_token;
  await page.request.post("/api/projects", {
    data: { name: "Shop backend" },
    headers: { authorization: `Bearer ${token}` },
  });
  await page.reload();
  await expect(page.getByRole("link", { name: "Shop backend" })).toBeVisible();
  await shot(page, "projects");

  await page.getByRole("link", { name: "Shop backend" }).click();
  await page.getByLabel("Scan a lockfile or SBOM").setInputFiles({
    name: "requirements.txt",
    mimeType: "text/plain",
    buffer: Buffer.from(REQUIREMENTS),
  });
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  const outcome = page.getByText(/^requirements\.txt: .* in 7 packages/);
  await expect(outcome).toBeVisible({ timeout: 150_000 });
  // A partial scan would make a misleading demo; record again later instead.
  expect(await outcome.textContent()).not.toContain("couldn't be checked");
  await page.getByRole("region", { name: "Summary" }).scrollIntoViewIfNeeded();
  await shot(page, "summary");

  await page.getByRole("group", { name: "Filters" }).scrollIntoViewIfNeeded();
  await shot(page, "findings");
  await page.getByRole("row").nth(1).getByRole("button").click();
  await expect(page.getByRole("button", { name: "Close details" })).toBeVisible();
  await shot(page, "finding-detail");
  await page.getByRole("button", { name: "Close details" }).click();

  await page.getByRole("link", { name: "Threat model" }).click();
  await page.getByLabel("Name").fill("Shop backend");
  await page.getByLabel("Architecture description").fill(ARCHITECTURE);
  await page.getByRole("button", { name: "Create threat model" }).click();
  for (const threat of THREATS) {
    await page.getByRole("button", { name: "Add a threat" }).click();
    await page.getByLabel("STRIDE category").selectOption(threat.category);
    await page.getByLabel("Title").fill(threat.title);
    await page.getByLabel("How an attacker would do it").fill(threat.how);
    await page.getByLabel("Mitigation (optional)").fill(threat.fix);
    await page.getByRole("button", { name: "Add threat" }).click();
    await expect(page.getByRole("listitem", { name: threat.title })).toBeVisible();
  }
  await shot(page, "threat-model");
});
