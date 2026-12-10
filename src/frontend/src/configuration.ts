export type AppSettings = {
  api: {
    baseUrl: string;
  };
};

type JsonObject = { [key: string]: unknown };

function isObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Objects merge recursively; arrays and scalar values replace their defaults.
export function mergeSettings(defaults: JsonObject, overrides: JsonObject): JsonObject {
  const result = { ...defaults };
  for (const [key, value] of Object.entries(overrides)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw new Error("کلید نامعتبر در تنظیمات پنل.");
    }
    result[key] = isObject(value)
      ? mergeSettings(isObject(result[key]) ? result[key] : {}, value)
      : value;
  }
  return result;
}

async function readSettings(path: string, optional: boolean): Promise<JsonObject> {
  const response = await fetch(path, { cache: "no-store", credentials: "same-origin" });
  if (optional && response.status === 404) return {};
  if (!response.ok) throw new Error(`بارگذاری تنظیمات پنل ناموفق بود: ${path}`);
  const contentType = response.headers.get("Content-Type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new Error(`فایل تنظیمات باید JSON باشد: ${path}`);
  }
  const value: unknown = await response.json();
  if (!isObject(value)) throw new Error(`ساختار تنظیمات پنل نامعتبر است: ${path}`);
  return value;
}

export async function loadSettings(location: Pick<Location, "hostname" | "origin"> = window.location): Promise<AppSettings> {
  const defaults = await readSettings("/default.appsettings.json", false);
  const hostname = location.hostname.toLowerCase();
  const overrides = await readSettings(`/${encodeURIComponent(hostname)}.appsettings.json`, true);
  const settings = mergeSettings(mergeSettings({}, defaults), overrides);
  if (!isObject(settings.api) || typeof settings.api.baseUrl !== "string" || !settings.api.baseUrl.trim()) {
    throw new Error("مقدار api.baseUrl در تنظیمات پنل الزامی است.");
  }
  const url = new URL(settings.api.baseUrl, location.origin);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error("آدرس API باید HTTP یا HTTPS و بدون نام کاربری، رمز، query یا fragment باشد.");
  }
  url.pathname = url.pathname.replace(/\/+$/, "") + "/";
  return { api: { baseUrl: url.href } };
}

export function apiUrl(settings: AppSettings, path: string): string {
  return new URL(path, settings.api.baseUrl).href;
}
