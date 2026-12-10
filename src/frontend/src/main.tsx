import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/vazirmatn";
import "./style.css";
import { loadSettings, apiUrl, type AppSettings } from "./configuration";
import {
  SecurityPanel,
  RecoveryPanel,
  PolicyEditor,
  BansPanel,
  UserSessions,
  localDate,
  expiry,
  type SecurityPolicy,
  type Grant,
} from "./security";

type Session = {
  user: string;
  csrf: string;
  id: string;
  expires: string | null;
  mustChangePassword: boolean;
  roles: string[];
  permissions: string[];
};
type User = {
  name: string;
  maxTunnels: number;
  enabled: boolean;
  admin: boolean;
  roles: string[];
  activeTunnels: number;
  security: SecurityPolicy;
  serviceAccess: Grant[];
  roleAccess: Grant[];
};
type Role = { name: string; permissions: string[] };
type Token = {
  id: string;
  label: string;
  ip: string;
  created: string;
  expires: string;
  current: boolean;
  lastActivity: string;
};
type Tunnel = {
  id: string;
  user: string;
  publicIp: string;
  port: number;
  streams: number;
};
type Usage = {
  user: string;
  tunnelId: string;
  publicIp: string;
  port: number;
  day: string | null;
  uploadBytes: number;
  downloadBytes: number;
  connections: number;
  lastActivity: string;
};
type Tab =
  | "overview"
  | "tokens"
  | "users"
  | "roles"
  | "tunnels"
  | "statistics"
  | "security"
  | "bans";
type Modal =
  | { type: "user"; user?: User }
  | { type: "policy"; user: User }
  | { type: "sessions"; user: User }
  | { type: "role"; role?: Role }
  | { type: "assign"; user: User }
  | { type: "password" }
  | { type: "token" }
  | { type: "secret"; title: string; value: string }
  | { type: "confirm"; title: string; run: () => Promise<void> };
const permissionNames: Record<string, string> = {
  "users.manage": "مدیریت کاربران",
  "roles.manage": "مدیریت نقش و دسترسی",
  "tunnels.view": "مشاهده همه تونل‌ها",
  "tunnels.manage": "قطع تونل‌ها",
  "statistics.view": "مشاهده آمار همه کاربران",
};
const tabNames: Record<Tab, string> = {
  security: "امنیت حساب",
  bans: "IPهای مسدود",
  overview: "نمای کلی",
  tokens: "توکن‌های من",
  users: "کاربران",
  roles: "نقش‌ها و دسترسی‌ها",
  tunnels: "تونل‌های فعال",
  statistics: "آمار کاربران",
};
const icons: Record<Tab, string> = {
  security: "⚿",
  bans: "⊘",
  overview: "◈",
  tokens: "⌘",
  users: "♙",
  roles: "◇",
  tunnels: "⇄",
  statistics: "▥",
};
const date = (value: string | null) =>
  value
    ? new Date(value).toLocaleString("fa-IR", {
        dateStyle: "short",
        timeStyle: "short",
      })
    : "نامحدود";
function bytes(n: number) {
  if (!n) return "0 B";
  const i = Math.min(4, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toLocaleString("en", { maximumFractionDigits: 2 })} ${["B", "KB", "MB", "GB", "TB"][i]}`;
}
function fields(e: FormEvent<HTMLFormElement>) {
  e.preventDefault();
  return new FormData(e.currentTarget);
}
function App({ settings }: { settings: AppSettings }) {
  const [session, setSession] = useState<Session | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [tab, setTab] = useState<Tab>("overview");
  const [modal, setModal] = useState<Modal | null>(null);
  const [usage, setUsage] = useState<Usage[]>([]);
  const [statistics, setStatistics] = useState<Usage[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [tokens, setTokens] = useState<Token[]>([]);
  const [tunnels, setTunnels] = useState<Tunnel[]>([]);
  const can = (p: string) => session?.permissions.includes(p) ?? false;
  async function api<T = unknown>(
    path: string,
    method = "GET",
    body?: unknown,
    csrf = session?.csrf,
    background = false,
  ): Promise<T> {
    const response = await fetch(apiUrl(settings, path), {
      method,
      credentials: "include",
      headers: {
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(csrf ? { "X-CSRF": csrf } : {}),
        ...(background ? { "X-Background": "true" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) {
      if (response.status === 401 && path !== "login") {
        setSession(null);
        setModal(null);
      }
      const data = (await response.json().catch(() => ({}))) as {
        error?: string;
        detail?: string;
      };
      throw new Error(
        response.status === 429
          ? `تعداد درخواست‌ها بیش از حد است. ${response.headers.get("Retry-After") ?? "چند"} ثانیه دیگر تلاش کنید.`
          : (data.error ??
              data.detail ??
              (response.status === 403
                ? "اجازه انجام این کار را ندارید یا نشست منقضی شده است."
                : response.status === 401
                  ? "نام کاربری، رمز / توکن یا کد دومرحله‌ای معتبر نیست."
                  : "انجام درخواست ناموفق بود.")),
      );
    }
    return (await response
      .text()
      .then((text) => (text ? JSON.parse(text) : undefined))) as T;
  }
  async function refresh(s: Session, background = false) {
    if (s.mustChangePassword) return;
    const results = await Promise.all([
      api<Usage[]>("usage", "GET", undefined, s.csrf, background),
      api<Token[]>("tokens", "GET", undefined, s.csrf, background),
      api<Tunnel[]>("tunnels", "GET", undefined, s.csrf, background),
      s.permissions.some((p) => ["users.manage", "roles.manage"].includes(p))
        ? api<User[]>("users", "GET", undefined, s.csrf, background)
        : Promise.resolve([]),
      s.permissions.includes("roles.manage")
        ? api<{ roles: Role[]; permissions: string[] }>(
            "roles",
            "GET",
            undefined,
            s.csrf,
            background,
          )
        : Promise.resolve({ roles: [], permissions: [] }),
      s.permissions.includes("statistics.view")
        ? api<Usage[]>("statistics", "GET", undefined, s.csrf, background)
        : Promise.resolve([]),
    ]);
    setUsage(results[0]);
    setTokens(results[1]);
    setTunnels(results[2]);
    setUsers(results[3]);
    setRoles(results[4].roles);
    setPermissions(results[4].permissions);
    setStatistics(results[5]);
  }
  async function load(background = false) {
    const s = await api<Session>(
      "session",
      "GET",
      undefined,
      undefined,
      background,
    );
    await refresh(s, background);
    setSession(s);
  }
  useEffect(() => {
    load()
      .catch((e) => {
        if (!String(e).includes("نام کاربری")) setError("");
      })
      .finally(() => setLoading(false));
  }, []);
  useEffect(() => {
    if (!session) return;
    const timer = window.setInterval(() => {
      load(true).catch((e) => setError(String(e.message)));
    }, 10000);
    return () => clearInterval(timer);
  }, [session?.id]);
  const visibleTabs: Tab[] = ["overview", "tokens", "tunnels", "security"];
  if (can("users.manage")) visibleTabs.push("bans");
  if (can("users.manage") || can("roles.manage")) visibleTabs.push("users");
  if (can("roles.manage")) visibleTabs.push("roles");
  if (can("statistics.view")) visibleTabs.push("statistics");
  const activeTab = visibleTabs.includes(tab) ? tab : "overview";
  async function act(work: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await work();
    } catch (e) {
      setError(e instanceof Error ? e.message : "خطای ارتباط با سرور");
    } finally {
      setBusy(false);
    }
  }
  async function mutate(path: string, method: string, body?: unknown) {
    await api(path, method, body);
    setModal(null);
    setNotice("تغییرات ذخیره شد.");
    await load();
  }
  const totals = usage.filter((r) => !r.day);
  const up = totals.reduce((sum, r) => sum + r.uploadBytes, 0),
    down = totals.reduce((sum, r) => sum + r.downloadBytes, 0);
  const banner = (
    <>
      {error && (
        <div role="alert" className="banner error">
          {error}
          <button onClick={() => setError("")} aria-label="بستن خطا">
            ×
          </button>
        </div>
      )}
      {notice && (
        <div role="status" className="banner success">
          {notice}
        </div>
      )}
    </>
  );
  if (loading)
    return <div className="loading">در حال بارگذاری Dorbit Hub…</div>;
  if (!session)
    return (
      <main className="login-page">
        <div className="login-intro">
          <div className="brand">
            <b className="logo">D</b>
            <span>
              Dorbit Hub<small>TUNNEL MANAGEMENT</small>
            </span>
          </div>
          <h1>
            اتصال‌هایت را
            <br />
            در اختیار بگیر.
          </h1>
          <p>
            تونل‌ها، دسترسی‌ها و مصرف ترافیک؛
            <br />
            همه در یک فضای ساده و امن.
          </p>
          <div className="orbit">
            ⇄<span>TCP · HTTP · WebSocket</span>
          </div>
        </div>
        <section className="login-card">
          <span className="eyebrow">خوش آمدید</span>
          <h2>ورود به پنل</h2>
          <p className="muted">
            با حساب خود وارد شوید و اتصال‌هایتان را مدیریت کنید.
          </p>
          {banner}
          {recoveryCodes.length > 0 && (
            <section>
              <h3>کدهای پشتیبان MFA</h3>
              <p>
                این کدها فقط یک‌بار نمایش داده می‌شوند. هر کد برای یک ورود قابل
                استفاده است؛ آن‌ها را در جای امن ذخیره کنید.
              </p>
              <textarea
                aria-label="کدهای پشتیبان"
                readOnly
                value={recoveryCodes.join("\n")}
                rows={10}
                dir="ltr"
              />
              <button onClick={() => setRecoveryCodes([])}>
                کدها را ذخیره کردم
              </button>
            </section>
          )}
          <form
            onSubmit={(e) => {
              const f = fields(e);
              void act(async () => {
                await api("login", "POST", {
                  user: f.get("user"),
                  password: f.get("credential"),
                  mfaCode: f.get("mfa") || null,
                });
                await load();
              });
            }}
          >
            <label>
              نام کاربری
              <input
                name="user"
                autoComplete="username"
                required
                maxLength={64}
                dir="ltr"
              />
            </label>
            <label>
              رمز عبور یا توکن JWT
              <input
                name="credential"
                type="password"
                autoComplete="current-password"
                required
                maxLength={8192}
                dir="ltr"
              />
            </label>
            <label>
              کد دومرحله‌ای یا پشتیبان (اگر فعال است)
              <input
                name="mfa"
                maxLength={16}
                autoComplete="one-time-code"
                dir="ltr"
              />
            </label>
            <button className="primary wide" disabled={busy}>
              {busy ? "در حال ورود…" : "ورود به داشبورد ←"}
            </button>
          </form>
          <details>
            <summary>رمز را فراموش کرده‌ام</summary>
            <RecoveryPanel api={api} />
          </details>
          <p className="login-note">
            از توکن معتبر خود هم می‌توانید برای ورود استفاده کنید.
          </p>
        </section>
      </main>
    );
  function usageTable(rows: Usage[], all = false) {
    return (
      <Table
        headers={[
          ...(all ? ["کاربر"] : []),
          "IP منتشرکننده",
          "پورت مقصد",
          "آپلود",
          "دانلود",
          "اتصال",
          "آخرین فعالیت",
        ]}
        empty={!rows.length}
      >
        {rows.map((r) => (
          <tr key={`${r.user}:${r.tunnelId}`}>
            {all && <td>{r.user}</td>}
            <td>
              <code>{r.publicIp}</code>
            </td>
            <td>
              <code>{r.port}</code>
            </td>
            <td className="numeric">{bytes(r.uploadBytes)}</td>
            <td className="numeric">{bytes(r.downloadBytes)}</td>
            <td>{r.connections.toLocaleString("fa")}</td>
            <td>{date(r.lastActivity)}</td>
          </tr>
        ))}
      </Table>
    );
  }
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <b className="logo">D</b>
          <span>
            Dorbit Hub<small>CONTROL PANEL</small>
          </span>
        </div>
        <div className="nav-caption">فضای کار</div>
        <nav>
          {visibleTabs.map((t) => (
            <button
              key={t}
              className={activeTab === t ? "active" : ""}
              onClick={() => {
                setTab(t);
                setError("");
                setNotice("");
              }}
            >
              <span aria-hidden="true">{icons[t]}</span>
              {tabNames[t]}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <span className="avatar">
            {session.user.slice(0, 1).toUpperCase()}
          </span>
          <div>
            <strong>{session.user}</strong>
            <small>{session.roles.join("، ") || "بدون نقش"}</small>
          </div>
          <button
            title="خروج"
            aria-label="خروج"
            disabled={busy}
            onClick={() =>
              void act(async () => {
                await api("logout", "POST");
                setSession(null);
                setModal(null);
              })
            }
          >
            ↪
          </button>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <span className="breadcrumb">
            فضای کار <span>/</span> {tabNames[activeTab]}
          </span>
          <div className="top-actions">
            <span className="live-dot" /> <small>به‌روزرسانی هر ۱۰ ثانیه</small>
            <button onClick={() => setModal({ type: "password" })}>
              تغییر رمز
            </button>
          </div>
        </header>
        <div className="content">
          {banner}
          <div className="page-heading">
            <div>
              <span className="eyebrow">
                DORBIT / {activeTab.toUpperCase()}
              </span>
              <h1>{tabNames[activeTab]}</h1>
              <p className="muted">
                {activeTab === "overview"
                  ? `سلام ${session.user}، اینجا وضعیت اتصال‌ها و مصرف شماست.`
                  : "دسترسی روشن، مدیریت ساده و اطلاعات به‌روز."}
              </p>
            </div>
            <button disabled={busy} onClick={() => void act(load)}>
              ↻ به‌روزرسانی
            </button>
          </div>
          {session.mustChangePassword ? (
            <section className="card initial-password">
              <h2>رمز اولیه را تغییر دهید</h2>
              <p>
                برای استفاده از پنل و انتشار تونل، ابتدا رمز اولیه حساب را تغییر
                دهید.
              </p>
              <button
                className="primary"
                onClick={() => setModal({ type: "password" })}
              >
                تغییر رمز عبور
              </button>
            </section>
          ) : (
            <>
              {activeTab === "security" && (
                <SecurityPanel
                  api={api}
                  onSignOut={(codes) => {
                    setRecoveryCodes(codes ?? []);
                    setSession(null);
                    setModal(null);
                  }}
                />
              )}
              {activeTab === "bans" && <BansPanel api={api} />}
              {activeTab === "overview" && (
                <>
                  <div className="metrics">
                    <Metric
                      title="مجموع ترافیک"
                      value={bytes(up + down)}
                      icon="⇅"
                    />
                    <Metric
                      title="آپلود از منتشرکننده"
                      value={bytes(up)}
                      icon="↑"
                    />
                    <Metric
                      title="دانلود به منتشرکننده"
                      value={bytes(down)}
                      icon="↓"
                    />
                    <Metric
                      title="تونل‌های فعال من"
                      value={String(
                        tunnels.filter((t) => t.user === session.user).length,
                      )}
                      icon="⇄"
                    />
                  </div>
                  <section className="card">
                    <div className="section-heading">
                      <div>
                        <h2>روند مصرف</h2>
                        <p className="muted">
                          مجموع آپلود و دانلود در ۱۴ روز اخیر · روزهای UTC
                        </p>
                      </div>
                      <span className="badge">۱۴ روز</span>
                    </div>
                    <UsageChart rows={usage} />
                  </section>
                  <section className="card">
                    <div className="section-heading">
                      <div>
                        <h2>مصرف به تفکیک تونل</h2>
                        <p className="muted">
                          IP عمومی دستگاه منتشرکننده و پورت محلی مقصد
                        </p>
                      </div>
                      <span className="badge">{totals.length} مسیر</span>
                    </div>
                    {usageTable(totals)}
                    <p className="footnote">
                      آمار در حافظه جمع‌آوری و هر دقیقه ذخیره می‌شود. آپلود و
                      دانلود از دید دستگاه منتشرکننده است.
                    </p>
                  </section>
                </>
              )}
              {activeTab === "tokens" && (
                <section className="card">
                  <div className="section-heading">
                    <div>
                      <h2>توکن‌های فعال من</h2>
                      <p className="muted">
                        عمر توکن تابع سیاست حساب است. لغو آن، تونل‌های وابسته را
                        هم قطع می‌کند.
                      </p>
                    </div>
                    <button
                      className="primary"
                      onClick={() => setModal({ type: "token" })}
                    >
                      + ساخت توکن
                    </button>
                    <button
                      className="danger"
                      disabled={busy}
                      onClick={() =>
                        setModal({
                          type: "confirm",
                          title: "از تمام دستگاه‌ها خارج شوید؟",
                          run: async () => {
                            await api("logout-all", "POST");
                            setSession(null);
                            setModal(null);
                          },
                        })
                      }
                    >
                      خروج از تمام دستگاه‌ها
                    </button>
                  </div>
                  <Table
                    headers={[
                      "عنوان",
                      "IP ورود",
                      "ساخته‌شده",
                      "انقضا",
                      "آخرین فعالیت",
                      "عملیات",
                    ]}
                    empty={!tokens.length}
                  >
                    {tokens.map((t) => (
                      <tr key={t.id}>
                        <td>
                          {t.label}{" "}
                          {t.current && (
                            <span className="badge green">نشست فعلی</span>
                          )}
                        </td>
                        <td>
                          <code>{t.ip}</code>
                        </td>
                        <td>{date(t.created)}</td>
                        <td>{date(t.expires)}</td>
                        <td>{date(t.lastActivity)}</td>
                        <td>
                          <button
                            className="danger"
                            onClick={() =>
                              setModal({
                                type: "confirm",
                                title: t.current
                                  ? "نشست فعلی لغو شود؟ از پنل خارج می‌شوید."
                                  : `توکن «${t.label}» لغو شود؟`,
                                run: async () => {
                                  await api(`tokens/${t.id}`, "DELETE");
                                  setModal(null);
                                  if (t.current) setSession(null);
                                  else await load();
                                },
                              })
                            }
                          >
                            لغو توکن
                          </button>
                        </td>
                      </tr>
                    ))}
                  </Table>
                </section>
              )}
              {activeTab === "users" && (
                <section className="card">
                  <div className="section-heading">
                    <div>
                      <h2>کاربران</h2>
                      <p className="muted">
                        سهمیه تونل و وضعیت حساب، مستقل از دسترسی‌های پنل است.
                      </p>
                    </div>
                    {can("users.manage") && (
                      <button
                        className="primary"
                        onClick={() => setModal({ type: "user" })}
                      >
                        + کاربر جدید
                      </button>
                    )}
                  </div>
                  <Table
                    headers={[
                      "نام کاربری",
                      "نقش‌ها",
                      "تونل / سقف",
                      "وضعیت",
                      "عملیات",
                    ]}
                    empty={!users.length}
                  >
                    {users.map((u) => (
                      <tr key={u.name}>
                        <td>
                          <strong>{u.name}</strong>
                        </td>
                        <td>{u.roles.join("، ") || "—"}</td>
                        <td>
                          {u.activeTunnels} / {u.maxTunnels}
                        </td>
                        <td>
                          <span className={`badge ${u.enabled ? "green" : ""}`}>
                            {u.enabled ? "فعال" : "غیرفعال"}
                          </span>
                        </td>
                        <td className="actions">
                          {can("users.manage") && (
                            <button
                              onClick={() =>
                                setModal({ type: "user", user: u })
                              }
                            >
                              ویرایش
                            </button>
                          )}
                          {can("users.manage") && (
                            <>
                              <button
                                onClick={() =>
                                  setModal({ type: "policy", user: u })
                                }
                              >
                                سیاست امنیتی
                              </button>
                              <button
                                onClick={() =>
                                  setModal({ type: "sessions", user: u })
                                }
                              >
                                نشست‌ها
                              </button>
                            </>
                          )}
                          {!u.admin && can("roles.manage") && (
                            <button
                              onClick={() =>
                                setModal({ type: "assign", user: u })
                              }
                            >
                              نقش‌ها
                            </button>
                          )}
                          {!u.admin && can("users.manage") && (
                            <>
                              <button
                                onClick={() =>
                                  setModal({
                                    type: "confirm",
                                    title: `رمز ${u.name} بازنشانی شود؟ توکن‌ها و تونل‌های فعلی غیرفعال می‌شوند.`,
                                    run: async () => {
                                      const r = await api<{ password: string }>(
                                        `users/${encodeURIComponent(u.name)}/reset-password`,
                                        "POST",
                                      );
                                      setModal({
                                        type: "secret",
                                        title: "رمز جدید کاربر",
                                        value: r.password,
                                      });
                                      await load();
                                    },
                                  })
                                }
                              >
                                بازنشانی رمز
                              </button>
                              <button
                                className="danger"
                                onClick={() =>
                                  setModal({
                                    type: "confirm",
                                    title: `کاربر ${u.name} حذف شود؟`,
                                    run: () =>
                                      mutate(
                                        `users/${encodeURIComponent(u.name)}`,
                                        "DELETE",
                                      ),
                                  })
                                }
                              >
                                حذف
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                  </Table>
                </section>
              )}
              {activeTab === "roles" && (
                <section className="card">
                  <div className="section-heading">
                    <div>
                      <h2>نقش‌ها و دسترسی‌ها</h2>
                      <p className="muted">
                        هر کاربر می‌تواند چند نقش داشته باشد. دسترسی‌ها با هم
                        جمع می‌شوند.
                      </p>
                    </div>
                    <button
                      className="primary"
                      onClick={() => setModal({ type: "role" })}
                    >
                      + نقش جدید
                    </button>
                  </div>
                  <div className="role-grid">
                    {roles.map((r) => (
                      <article className="role-card" key={r.name}>
                        <div className="section-heading">
                          <h3>{r.name}</h3>
                          <span className="badge">
                            {r.permissions.length} دسترسی
                          </span>
                        </div>
                        <ul>
                          {r.permissions.length ? (
                            r.permissions.map((p) => (
                              <li key={p}>✓ {permissionNames[p] ?? p}</li>
                            ))
                          ) : (
                            <li className="muted">
                              آمار شخصی، توکن‌ها و تونل‌های خود
                            </li>
                          )}
                        </ul>
                        {r.name !== "admin" && (
                          <div className="actions">
                            <button
                              onClick={() =>
                                setModal({ type: "role", role: r })
                              }
                            >
                              ویرایش
                            </button>
                            {r.name !== "user" && (
                              <button
                                className="danger"
                                onClick={() =>
                                  setModal({
                                    type: "confirm",
                                    title: `نقش ${r.name} حذف شود؟ ابتدا باید از کاربران برداشته شود.`,
                                    run: () =>
                                      mutate(
                                        `roles/${encodeURIComponent(r.name)}`,
                                        "DELETE",
                                      ),
                                  })
                                }
                              >
                                حذف
                              </button>
                            )}
                          </div>
                        )}
                      </article>
                    ))}
                  </div>
                </section>
              )}
              {activeTab === "tunnels" && (
                <section className="card">
                  <div className="section-heading">
                    <div>
                      <h2>تونل‌های فعال</h2>
                      <p className="muted">
                        {can("tunnels.view")
                          ? "تونل‌های همه کاربران"
                          : "تونل‌های منتشرشده توسط شما"}{" "}
                        · قطع تونل ممکن است با اتصال مجدد CLI همراه شود.
                      </p>
                    </div>
                    <span className="badge green">{tunnels.length} آنلاین</span>
                  </div>
                  <Table
                    headers={[
                      "کاربر",
                      "IP عمومی",
                      "پورت",
                      "اتصال فعال",
                      "مسیر",
                      ...(can("tunnels.manage") ? ["عملیات"] : []),
                    ]}
                    empty={!tunnels.length}
                  >
                    {tunnels.map((t) => (
                      <tr key={t.id}>
                        <td>{t.user}</td>
                        <td>
                          <code>{t.publicIp}</code>
                        </td>
                        <td>
                          <code>{t.port}</code>
                        </td>
                        <td>{t.streams}</td>
                        <td>
                          <a
                            href={`/tunnels/${t.id}/`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {t.id.slice(0, 12)}… ↗
                          </a>
                        </td>
                        {can("tunnels.manage") && (
                          <td>
                            <button
                              className="danger"
                              onClick={() =>
                                setModal({
                                  type: "confirm",
                                  title: "این تونل قطع شود؟",
                                  run: () =>
                                    mutate(`tunnels/${t.id}`, "DELETE"),
                                })
                              }
                            >
                              قطع اتصال
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </Table>
                </section>
              )}
              {activeTab === "statistics" && (
                <section className="card">
                  <div className="section-heading">
                    <div>
                      <h2>مصرف کاربران</h2>
                      <p className="muted">
                        مجموع مصرف هر کاربر به تفکیک IP منتشرکننده و پورت مقصد
                      </p>
                    </div>
                  </div>
                  {usageTable(
                    statistics.filter((r) => !r.day),
                    true,
                  )}
                </section>
              )}
            </>
          )}
          <footer>
            Dorbit Hub <span>اتصال‌های شما، تحت کنترل شما.</span>
          </footer>
        </div>
      </main>
      {modal && (
        <div className="modal-backdrop">
          <section
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="modal-title"
          >
            <button
              className="close"
              aria-label="بستن"
              disabled={busy}
              onClick={() => setModal(null)}
            >
              ×
            </button>
            <h2 id="modal-title">
              {modal.type === "user"
                ? modal.user
                  ? "ویرایش کاربر"
                  : "کاربر جدید"
                : modal.type === "policy"
                  ? `سیاست امنیتی ${modal.user.name}`
                  : modal.type === "sessions"
                    ? `نشست‌های ${modal.user.name}`
                    : modal.type === "role"
                      ? "تنظیم نقش"
                      : modal.type === "assign"
                        ? `نقش‌های ${modal.user.name}`
                        : modal.type === "password"
                          ? "تغییر رمز عبور"
                          : modal.type === "token"
                            ? "ساخت توکن JWT"
                            : modal.title}
            </h2>
            {error && (
              <div className="banner error" role="alert">
                {error}
              </div>
            )}
            {modal.type === "policy" && (
              <PolicyEditor
                api={api}
                user={modal.user}
                onSaved={async () => {
                  const own = modal.user.name === session.user;
                  setModal(null);
                  if (own) setSession(null);
                  else await load();
                }}
              />
            )}
            {modal.type === "sessions" && (
              <UserSessions
                api={api}
                name={modal.user.name}
                onRevoked={async () => {
                  const own = modal.user.name === session.user;
                  setModal(null);
                  if (own) setSession(null);
                  else await load();
                }}
              />
            )}
            {modal.type === "user" && (
              <form
                onSubmit={(e) => {
                  const f = fields(e);
                  void act(async () => {
                    const body = {
                      name: f.get("name"),
                      maxTunnels: Number(f.get("limit")),
                      enabled: f.get("enabled") === "on",
                    };
                    if (modal.user)
                      await mutate(
                        "users/" + encodeURIComponent(modal.user.name),
                        "PUT",
                        { maxTunnels: body.maxTunnels, enabled: body.enabled },
                      );
                    else {
                      const result = await api<{ password: string }>(
                        "users",
                        "POST",
                        body,
                      );
                      setModal({
                        type: "secret",
                        title: "رمز کاربر جدید",
                        value: result.password,
                      });
                      await load();
                    }
                  });
                }}
              >
                <label>
                  نام کاربری
                  <input
                    name="name"
                    dir="ltr"
                    pattern="[a-zA-Z0-9_.\-]{1,64}"
                    required
                    defaultValue={modal.user?.name}
                    readOnly={!!modal.user}
                  />
                </label>
                <label>
                  حداکثر تونل منتشرشده
                  <input
                    name="limit"
                    type="number"
                    min="0"
                    max="10000"
                    required
                    defaultValue={modal.user?.maxTunnels ?? 1}
                  />
                </label>
                <label className="check">
                  <input
                    name="enabled"
                    type="checkbox"
                    defaultChecked={modal.user?.enabled ?? true}
                    disabled={modal.user?.admin}
                  />
                  {modal.user?.admin && (
                    <input type="hidden" name="enabled" value="on" />
                  )}
                  حساب فعال
                </label>
                <p className="muted">
                  ساخت کاربر یک رمز تصادفی ایجاد می‌کند. ویرایش، رمز فعلی را حفظ
                  می‌کند.
                </p>
                <button className="primary" disabled={busy}>
                  ذخیره کاربر
                </button>
              </form>
            )}
            {modal.type === "role" && (
              <form
                onSubmit={(e) => {
                  const f = fields(e);
                  void act(() =>
                    mutate("roles", "POST", {
                      name: f.get("name"),
                      permissions: f.getAll("permissions"),
                    }),
                  );
                }}
              >
                <label>
                  نام نقش
                  <input
                    name="name"
                    dir="ltr"
                    required
                    pattern="[a-zA-Z0-9_.\-]{1,64}"
                    defaultValue={modal.role?.name}
                    readOnly={!!modal.role}
                  />
                </label>
                <fieldset>
                  <legend>دسترسی‌ها</legend>
                  {permissions.map((p) => (
                    <label className="check" key={p}>
                      <input
                        name="permissions"
                        type="checkbox"
                        value={p}
                        defaultChecked={modal.role?.permissions.includes(p)}
                      />
                      {permissionNames[p] ?? p}
                    </label>
                  ))}
                </fieldset>
                <p className="muted">
                  دسترسی مدیریت نقش‌ها، امکان اعطای همه دسترسی‌ها را فراهم
                  می‌کند.
                </p>
                <button className="primary" disabled={busy}>
                  ذخیره نقش
                </button>
              </form>
            )}
            {modal.type === "assign" && (
              <form
                onSubmit={(e) => {
                  const f = fields(e);
                  void act(() =>
                    mutate(
                      `users/${encodeURIComponent(modal.user.name)}/roles`,
                      "POST",
                      {
                        roles: f.getAll("roles"),
                        access: f.getAll("roles").map((name) => ({
                          service: String(name),
                          expires: expiry(f.get("roleExpiry:" + name)),
                        })),
                      },
                    ),
                  );
                }}
              >
                <fieldset>
                  <legend>نقش‌های کاربر</legend>
                  {roles.map((r) => (
                    <div key={r.name}>
                      <label className="check">
                        <input
                          type="checkbox"
                          name="roles"
                          value={r.name}
                          defaultChecked={modal.user.roles.includes(r.name)}
                        />
                        {r.name}
                      </label>
                      <label>
                        انقضای نقش {r.name}
                        <input
                          type="datetime-local"
                          name={"roleExpiry:" + r.name}
                          defaultValue={localDate(
                            modal.user.roleAccess.find(
                              (g) => g.service === r.name,
                            )?.expires,
                          )}
                        />
                      </label>
                    </div>
                  ))}
                </fieldset>
                <button className="primary" disabled={busy}>
                  ذخیره نقش‌ها
                </button>
              </form>
            )}
            {modal.type === "password" && (
              <form
                onSubmit={(e) => {
                  const f = fields(e);
                  void act(async () => {
                    await api("password", "POST", {
                      currentPassword: f.get("current"),
                      newPassword: f.get("next"),
                    });
                    setSession(null);
                    setModal(null);
                    setNotice("رمز تغییر کرد. دوباره وارد شوید.");
                  });
                }}
              >
                <label>
                  رمز فعلی
                  <input
                    type="password"
                    name="current"
                    required
                    autoComplete="current-password"
                    dir="ltr"
                  />
                </label>
                <label>
                  رمز جدید
                  <input
                    type="password"
                    name="next"
                    minLength={10}
                    maxLength={256}
                    required
                    autoComplete="new-password"
                    dir="ltr"
                  />
                </label>
                <p className="muted">
                  با تغییر رمز، همه توکن‌ها و تونل‌های حساب غیرفعال می‌شوند.
                </p>
                <button className="primary" disabled={busy}>
                  تغییر رمز و خروج
                </button>
              </form>
            )}
            {modal.type === "token" && (
              <form
                onSubmit={(e) => {
                  const f = fields(e);
                  void act(async () => {
                    const result = await api<{ token: string }>(
                      "tokens",
                      "POST",
                      {
                        label: f.get("label"),
                        lifetimeMinutes: f.get("lifetime")
                          ? Number(f.get("lifetime"))
                          : null,
                        unlimited: f.get("unlimited") === "on",
                      },
                    );
                    setModal({
                      type: "secret",
                      title: "توکن JWT جدید",
                      value: result.token,
                    });
                    await load();
                  });
                }}
              >
                <label>
                  عنوان توکن
                  <input
                    name="label"
                    required
                    maxLength={80}
                    placeholder="مثلاً لپ‌تاپ شخصی"
                  />
                </label>
                <p className="muted">
                  عمر توکن از سقف تعیین‌شده توسط مدیر بیشتر نمی‌شود. نامحدود فقط
                  برای حساب مجاز قابل استفاده است.
                </p>
                <label>
                  عمر توکن به دقیقه؛ خالی یعنی سیاست حساب
                  <input name="lifetime" type="number" min={1} />
                </label>
                <label className="check">
                  <input name="unlimited" type="checkbox" />
                  بدون انقضای JWT (در صورت مجوز مدیر)
                </label>
                <button className="primary" disabled={busy}>
                  ساخت توکن
                </button>
              </form>
            )}
            {modal.type === "secret" && (
              <>
                <p className="muted">
                  این مقدار فقط همین‌جا نمایش داده می‌شود. آن را در جای امن نگه
                  دارید.
                </p>
                <textarea
                  className="secret"
                  readOnly
                  value={modal.value}
                  dir="ltr"
                  rows={5}
                  aria-label="رمز یا توکن ایجاد شده"
                />
                <button
                  className="primary"
                  onClick={() =>
                    void act(async () => {
                      await navigator.clipboard.writeText(modal.value);
                      setNotice("کپی شد.");
                    })
                  }
                >
                  کپی
                </button>
                <button onClick={() => setModal(null)}>بستن</button>
              </>
            )}
            {modal.type === "confirm" && (
              <div className="actions">
                <button
                  className="danger"
                  disabled={busy}
                  onClick={() => void act(modal.run)}
                >
                  تأیید
                </button>
                <button disabled={busy} onClick={() => setModal(null)}>
                  انصراف
                </button>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
function Table({
  headers,
  empty,
  children,
}: {
  headers: string[];
  empty: boolean;
  children: ReactNode;
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {empty ? (
            <tr>
              <td className="empty" colSpan={headers.length}>
                هنوز اطلاعاتی برای نمایش وجود ندارد.
              </td>
            </tr>
          ) : (
            children
          )}
        </tbody>
      </table>
    </div>
  );
}
function Metric({
  title,
  value,
  icon,
}: {
  title: string;
  value: string;
  icon: string;
}) {
  return (
    <section className="metric">
      <div>
        <span className="muted">{title}</span>
        <strong dir="ltr">{value}</strong>
      </div>
      <span className="metric-icon">{icon}</span>
    </section>
  );
}
function UsageChart({ rows }: { rows: Usage[] }) {
  const days = Array.from({ length: 14 }, (_, i) => {
    const d = new Date();
    d.setUTCDate(d.getUTCDate() - 13 + i);
    return d.toISOString().slice(0, 10);
  });
  const values = days.map((day) =>
    rows
      .filter((r) => r.day === day)
      .reduce((sum, r) => sum + r.uploadBytes + r.downloadBytes, 0),
  );
  const max = Math.max(...values, 1);
  const points = values
    .map((v, i) => `${20 + i * 58.4},${155 - (v / max) * 125}`)
    .join(" ");
  return (
    <div className="chart">
      <svg
        viewBox="0 0 800 190"
        role="img"
        aria-label="نمودار مصرف ۱۴ روز اخیر"
      >
        <defs>
          <linearGradient id="fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#29aa9b" stopOpacity="0.24" />
            <stop offset="100%" stopColor="#29aa9b" stopOpacity="0.01" />
          </linearGradient>
        </defs>
        {[30, 70, 110, 155].map((y) => (
          <line key={y} x1="20" x2="780" y1={y} y2={y} stroke="#e9eef2" />
        ))}
        <polygon points={`20,155 ${points} 779.2,155`} fill="url(#fill)" />
        <polyline
          points={points}
          fill="none"
          stroke="#24978b"
          strokeWidth="3"
          strokeLinejoin="round"
        />
        {values.map((v, i) => (
          <circle
            key={i}
            cx={20 + i * 58.4}
            cy={155 - (v / max) * 125}
            r="4"
            fill="#24978b"
          >
            <title>
              {days[i]}: {bytes(v)}
            </title>
          </circle>
        ))}
      </svg>
      <div className="chart-labels">
        <span>{days[0]}</span>
        <span>
          {values.every((v) => !v)
            ? "پس از اولین اتصال، مصرف اینجا نمایش داده می‌شود."
            : `بیشترین مصرف روزانه: ${bytes(max)}`}
        </span>
        <span>{days[13]}</span>
      </div>
    </div>
  );
}
const root = createRoot(document.getElementById("root")!);
root.render(<div className="loading">در حال بارگذاری تنظیمات…</div>);
void loadSettings()
  .then(settings => root.render(<App settings={settings} />))
  .catch(error => root.render(
    <main className="login-page">
      <section className="login-card">
        <h1>خطا در تنظیمات پنل</h1>
        <p role="alert">{error instanceof Error ? error.message : "بارگذاری تنظیمات ناموفق بود."}</p>
        <button onClick={() => window.location.reload()}>تلاش مجدد</button>
      </section>
    </main>
  ));
