import { test, expect } from "@playwright/test";
import path from "node:path";
import { createHmac } from "node:crypto";

function totp(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret]
    .map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = createHmac("sha1", key).update(counter).digest();
  return String(
    (hash.readUInt32BE(hash.at(-1) & 15) & 0x7fffffff) % 1000000,
  ).padStart(6, "0");
}

test("dashboard, roles, JWT sign-in, revocation and mobile layout", async ({
  page,
  browser,
}) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && m.text().includes("Content Security Policy"))
      errors.push(m.text());
  });
  async function login(p, user, credential, mfa = "") {
    await p.goto("/");
    await p.getByLabel("نام کاربری", { exact: true }).fill(user);
    await p
      .getByLabel("رمز عبور یا توکن JWT", { exact: true })
      .fill(credential);
    if (mfa)
      await p
        .getByLabel("کد دومرحله‌ای یا پشتیبان (اگر فعال است)", { exact: true })
        .fill(mfa);
    await p.getByRole("button", { name: "ورود به داشبورد" }).click();
    await expect(
      p.getByRole("button", { name: "خروج", exact: true }),
    ).toBeVisible();
  }
  await login(page, "admin", "admin");
  expect(await page.evaluate(async () => {
    const loaded = await document.fonts.load('400 13px "Vazirmatn Variable"', "سلام");
    return loaded.length > 0 && loaded.every(font => font.status === "loaded")
      && getComputedStyle(document.body).fontFamily.includes("Vazirmatn Variable");
  })).toBe(true);
  await page
    .getByRole("button", { name: "تغییر رمز عبور", exact: true })
    .click();
  await page.getByLabel("رمز فعلی", { exact: true }).fill("admin");
  await page
    .getByLabel("رمز جدید", { exact: true })
    .fill("Browser-admin-password-123");
  await page
    .getByRole("button", { name: "تغییر رمز و خروج", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "ورود به پنل" }),
  ).toBeVisible();
  await login(page, "admin", "Browser-admin-password-123");
  await expect(
    page.getByRole("heading", { name: "مصرف به تفکیک تونل" }),
  ).toBeVisible();
  await page.screenshot({
    path: path.resolve("../../artifacts/e2e-results/dashboard-desktop.png"),
    fullPage: true,
  });
  await page
    .getByRole("navigation")
    .getByRole("button", { name: "کاربران", exact: true })
    .click();
  await page.getByRole("button", { name: "کاربر جدید" }).click();
  await page.getByLabel("نام کاربری", { exact: true }).fill("browser-user");
  await page.getByRole("button", { name: "ذخیره کاربر" }).click();
  const password = await page.getByLabel("رمز یا توکن ایجاد شده").inputValue();
  expect(password.length).toBe(20);
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "بستن", exact: true })
    .last()
    .click();
  const userContext = await browser.newContext({
    baseURL: "http://127.0.0.1:5099",
  });
  const userPage = await userContext.newPage();
  await login(userPage, "browser-user", password);
  await expect(
    userPage
      .getByRole("navigation")
      .getByRole("button", { name: "کاربران", exact: true }),
  ).toHaveCount(0);
  await expect(
    userPage
      .getByRole("navigation")
      .getByRole("button", { name: "نقش‌ها و دسترسی‌ها" }),
  ).toHaveCount(0);
  await page
    .getByRole("navigation")
    .getByRole("button", { name: "نقش‌ها و دسترسی‌ها" })
    .click();
  await page.getByRole("button", { name: "نقش جدید" }).click();
  await page.getByLabel("نام نقش", { exact: true }).fill("browser-support");
  await page.getByLabel("مدیریت کاربران", { exact: true }).check();
  await page.getByRole("button", { name: "ذخیره نقش", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "browser-support", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("navigation")
    .getByRole("button", { name: "کاربران", exact: true })
    .click();
  await page
    .getByRole("row")
    .filter({ hasText: "browser-user" })
    .getByRole("button", { name: "نقش‌ها", exact: true })
    .click();
  await page.getByLabel("browser-support", { exact: true }).check();
  await page.getByRole("button", { name: "ذخیره نقش‌ها", exact: true }).click();
  await userPage.reload();
  await expect(
    userPage
      .getByRole("navigation")
      .getByRole("button", { name: "کاربران", exact: true }),
  ).toBeVisible();
  await expect(
    userPage
      .getByRole("navigation")
      .getByRole("button", { name: "نقش‌ها و دسترسی‌ها" }),
  ).toHaveCount(0);
  await userPage
    .getByRole("navigation")
    .getByRole("button", { name: "توکن‌های من" })
    .click();
  await userPage.getByRole("button", { name: "ساخت توکن" }).click();
  await userPage.getByLabel("عنوان توکن", { exact: true }).fill("Browser JWT");
  await userPage
    .getByRole("dialog")
    .getByRole("button", { name: "ساخت توکن", exact: true })
    .click();
  const jwt = await userPage.getByLabel("رمز یا توکن ایجاد شده").inputValue();
  expect(jwt.split(".")).toHaveLength(3);
  await userPage
    .getByRole("dialog")
    .getByRole("button", { name: "بستن", exact: true })
    .last()
    .click();
  const jwtContext = await browser.newContext({
    baseURL: "http://127.0.0.1:5099",
    viewport: { width: 390, height: 844 },
  });
  const jwtPage = await jwtContext.newPage();
  await login(jwtPage, "browser-user", jwt);
  await expect(
    jwtPage.getByRole("heading", { name: "مصرف به تفکیک تونل" }),
  ).toBeVisible();
  expect(
    await jwtPage.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await jwtPage.screenshot({
    path: path.resolve("../../artifacts/e2e-results/dashboard-mobile.png"),
    fullPage: true,
  });
  await userPage
    .getByRole("row")
    .filter({ hasText: "Browser JWT" })
    .getByRole("button", { name: "لغو توکن" })
    .click();
  await userPage.getByRole("button", { name: "تأیید", exact: true }).click();
  await jwtPage.reload();
  await expect(
    jwtPage.getByRole("heading", { name: "ورود به پنل" }),
  ).toBeVisible();
  await page
    .getByRole("navigation")
    .getByRole("button", { name: "IPهای مسدود", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "IPهای مسدودشده" }),
  ).toBeVisible();
  await page
    .getByRole("navigation")
    .getByRole("button", { name: "کاربران", exact: true })
    .click();
  await page
    .getByRole("row")
    .filter({ hasText: "browser-user" })
    .getByRole("button", { name: "سیاست امنیتی", exact: true })
    .click();
  await page.getByLabel("حداکثر توکن فعال", { exact: true }).fill("2");
  await page
    .getByLabel("عمر JWT به دقیقه؛ خالی یعنی نامحدود", { exact: true })
    .fill("60");
  await page
    .getByLabel("مهلت بی‌فعالیتی به دقیقه؛ خالی یعنی نامحدود", { exact: true })
    .fill("10");
  await page
    .getByRole("button", { name: "ذخیره سیاست امنیتی", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await login(userPage, "browser-user", password);
  await userPage
    .getByRole("navigation")
    .getByRole("button", { name: "امنیت حساب", exact: true })
    .click();
  await expect(
    userPage.getByText("سقف توکن فعال: 2", { exact: false }),
  ).toBeVisible();
  await userPage
    .getByLabel("رمز فعلی برای فعال‌سازی MFA", { exact: true })
    .fill(password);
  await userPage
    .getByRole("button", { name: "آماده‌سازی Authenticator", exact: true })
    .click();
  const secret = await userPage
    .getByLabel("کلید Authenticator", { exact: true })
    .inputValue();
  await userPage
    .getByLabel("کد Authenticator", { exact: true })
    .fill(totp(secret));
  await userPage
    .getByRole("button", { name: "فعال‌سازی MFA و خروج", exact: true })
    .click();
  const recovery = (
    await userPage.getByLabel("کدهای پشتیبان", { exact: true }).inputValue()
  ).split("\n");
  expect(recovery).toHaveLength(10);
  await login(userPage, "browser-user", password, recovery[0]);
  await userPage
    .getByRole("navigation")
    .getByRole("button", { name: "امنیت حساب", exact: true })
    .click();
  await expect(
    userPage.getByLabel("رمز فعلی برای غیرفعال‌سازی MFA", { exact: true }),
  ).toBeVisible();
  await userPage.screenshot({
    path: path.resolve("../../artifacts/e2e-results/security-desktop.png"),
    fullPage: true,
  });
  await userPage.setViewportSize({ width: 390, height: 844 });
  expect(
    await userPage.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await userPage.screenshot({
    path: path.resolve("../../artifacts/e2e-results/security-mobile.png"),
    fullPage: true,
  });
  await userPage.setViewportSize({ width: 1440, height: 1000 });
  await userPage
    .getByRole("navigation")
    .getByRole("button", { name: "توکن‌های من", exact: true })
    .click();
  await userPage
    .getByRole("button", { name: "خروج از تمام دستگاه‌ها", exact: true })
    .click();
  await userPage.getByRole("button", { name: "تأیید", exact: true }).click();
  await expect(
    userPage.getByRole("heading", { name: "ورود به پنل" }),
  ).toBeVisible();
  await login(userPage, "browser-user", password, recovery[1]);
  await userPage
    .getByRole("navigation")
    .getByRole("button", { name: "امنیت حساب", exact: true })
    .click();
  await userPage
    .getByLabel("رمز فعلی برای غیرفعال‌سازی MFA", { exact: true })
    .fill(password);
  await userPage
    .getByLabel("کد MFA یا پشتیبان", { exact: true })
    .fill(recovery[2]);
  await userPage
    .getByRole("button", { name: "غیرفعال‌سازی MFA و خروج", exact: true })
    .click();
  await expect(
    userPage.getByRole("heading", { name: "ورود به پنل" }),
  ).toBeVisible();
  expect(errors).toEqual([]);
  await userContext.close();
  await jwtContext.close();
});
