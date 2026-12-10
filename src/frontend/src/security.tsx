import { useEffect, useState, type FormEvent } from "react";

export type Api = <T = unknown>(
  path: string,
  method?: string,
  body?: unknown,
) => Promise<T>;
export type Grant = { service: string; expires: string | null };
export type SecurityPolicy = {
  allowedIps: string[];
  maximumActiveTokens: number;
  tokenLifetimeMinutes: number | null;
  idleTimeoutMinutes: number | null;
};
type Profile = {
  email: string | null;
  mobile: string | null;
  mfaEnabled: boolean;
  security: SecurityPolicy;
};

function form(event: FormEvent<HTMLFormElement>) {
  event.preventDefault();
  return new FormData(event.currentTarget);
}
export const localDate = (value: string | null | undefined) => {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
};
export const expiry = (value: FormDataEntryValue | null) =>
  value ? new Date(String(value)).toISOString() : null;
function useOperation() {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await work();
      setMessage("عملیات انجام شد.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "خطای ارتباط با سرور");
    } finally {
      setBusy(false);
    }
  }
  const feedback = (
    <>
      {error && (
        <p role="alert" className="banner error">
          {error}
        </p>
      )}
      {message && <p role="status">{message}</p>}
    </>
  );
  return { busy, run, feedback };
}

export function RecoveryPanel({ api }: { api: Api }) {
  const { busy, run, feedback } = useOperation();
  const [challenge, setChallenge] = useState("");
  const [complete, setComplete] = useState(false);
  return (
    <section>
      <h3>بازیابی رمز عبور</h3>
      {feedback}
      {complete ? (
        <p>رمز تغییر کرد. با رمز جدید وارد شوید.</p>
      ) : !challenge ? (
        <form
          onSubmit={(e) => {
            const data = form(e);
            void run(async () => {
              const result = await api<{ challengeId: string }>(
                "recovery/request",
                "POST",
                { user: data.get("user"), channel: data.get("channel") },
              );
              setChallenge(result.challengeId);
            });
          }}
        >
          <label>
            نام کاربری بازیابی
            <input name="user" required maxLength={64} />
          </label>
          <label>
            روش دریافت کد
            <select name="channel">
              <option value="email">ایمیل تأییدشده</option>
              <option value="mobile">موبایل تأییدشده</option>
            </select>
          </label>
          <button disabled={busy}>ارسال کد بازیابی</button>
        </form>
      ) : (
        <form
          onSubmit={(e) => {
            const data = form(e);
            void run(async () => {
              await api("recovery/confirm", "POST", {
                challengeId: challenge,
                code: data.get("code"),
                newPassword: data.get("password"),
                mfaCode: data.get("mfa") || null,
              });
              setComplete(true);
            });
          }}
        >
          <p>اگر حساب فعال و اطلاعات تماس تأییدشده باشد، کد ارسال می‌شود.</p>
          <label>
            کد بازیابی
            <input
              name="code"
              required
              inputMode="numeric"
              pattern="[0-9]{6}"
              autoComplete="one-time-code"
            />
          </label>
          <label>
            رمز جدید بازیابی
            <input
              name="password"
              type="password"
              required
              minLength={10}
              maxLength={256}
              autoComplete="new-password"
            />
          </label>
          <label>
            کد MFA یا کد پشتیبان (اگر فعال است)
            <input name="mfa" maxLength={16} autoComplete="one-time-code" />
          </label>
          <button disabled={busy}>ذخیره رمز جدید</button>
          <button type="button" onClick={() => setChallenge("")}>
            درخواست کد دیگر
          </button>
        </form>
      )}
    </section>
  );
}

export function SecurityPanel({
  api,
  onSignOut,
}: {
  api: Api;
  onSignOut: (codes?: string[]) => void;
}) {
  const { busy, run, feedback } = useOperation();
  const [profile, setProfile] = useState<Profile>();
  const [setup, setSetup] = useState<{ secret: string; uri: string }>();
  const [challenge, setChallenge] = useState("");
  const refresh = async () =>
    setProfile(await api<Profile>("security/profile"));
  useEffect(() => {
    void run(refresh);
  }, []);
  return (
    <section className="card security-panel">
      <h2>امنیت حساب و اطلاعات تماس</h2>
      {feedback}
      {profile && (
        <>
          <p>
            ایمیل تأییدشده: <b dir="ltr">{profile.email ?? "ثبت نشده"}</b>
          </p>
          <p>
            موبایل تأییدشده: <b dir="ltr">{profile.mobile ?? "ثبت نشده"}</b>
          </p>
          <p>
            سقف توکن فعال: {profile.security.maximumActiveTokens} · عمر JWT:{" "}
            {profile.security.tokenLifetimeMinutes ?? "نامحدود"} دقیقه ·
            بی‌فعالیتی: {profile.security.idleTimeoutMinutes ?? "نامحدود"} دقیقه
          </p>
          <h3>تأیید اطلاعات تماس</h3>
          <form
            onSubmit={(e) => {
              const data = form(e);
              void run(async () => {
                const result = await api<{ challengeId: string }>(
                  "security/contact/request",
                  "POST",
                  { channel: data.get("channel"), value: data.get("value") },
                );
                setChallenge(result.challengeId);
              });
            }}
          >
            <label>
              نوع اطلاعات تماس
              <select name="channel">
                <option value="email">ایمیل</option>
                <option value="mobile">موبایل</option>
              </select>
            </label>
            <label>
              ایمیل یا شماره موبایل
              <input name="value" required maxLength={254} dir="ltr" />
            </label>
            <button disabled={busy}>ارسال کد تأیید</button>
          </form>
          {challenge && (
            <form
              onSubmit={(e) => {
                const data = form(e);
                void run(async () => {
                  await api("security/contact/confirm", "POST", {
                    challengeId: challenge,
                    code: data.get("code"),
                  });
                  setChallenge("");
                  await refresh();
                });
              }}
            >
              <label>
                کد تأیید تماس
                <input
                  name="code"
                  required
                  pattern="[0-9]{6}"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                />
              </label>
              <button disabled={busy}>تأیید و ثبت اطلاعات تماس</button>
            </form>
          )}
          <h3>احراز هویت دومرحله‌ای (TOTP)</h3>
          <p>
            {profile.mfaEnabled ? "فعال" : "غیرفعال"} · تغییر وضعیت، تمام
            نشست‌های فعلی را می‌بندد.
          </p>
          {!profile.mfaEnabled ? (
            <>
              <form
                onSubmit={(e) => {
                  const data = form(e);
                  void run(async () =>
                    setSetup(
                      await api("security/mfa/setup", "POST", {
                        password: data.get("password"),
                      }),
                    ),
                  );
                }}
              >
                <label>
                  رمز فعلی برای فعال‌سازی MFA
                  <input
                    name="password"
                    type="password"
                    required
                    autoComplete="current-password"
                  />
                </label>
                <button disabled={busy}>آماده‌سازی Authenticator</button>
              </form>
              {setup && (
                <form
                  onSubmit={(e) => {
                    const data = form(e);
                    void run(async () => {
                      const result = await api<{ recoveryCodes: string[] }>(
                        "security/mfa/enable",
                        "POST",
                        { code: data.get("code") },
                      );
                      onSignOut(result.recoveryCodes);
                    });
                  }}
                >
                  <p>
                    این کلید را در اپ Authenticator ثبت کنید؛ ظرف ۵ دقیقه با کد
                    آن تأیید کنید.
                  </p>
                  <label>
                    کلید Authenticator
                    <input readOnly value={setup.secret} dir="ltr" />
                  </label>
                  <label>
                    آدرس تنظیم Authenticator
                    <textarea readOnly value={setup.uri} dir="ltr" />
                  </label>
                  <label>
                    کد Authenticator
                    <input
                      name="code"
                      required
                      pattern="[0-9]{6}"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                    />
                  </label>
                  <button disabled={busy}>فعال‌سازی MFA و خروج</button>
                </form>
              )}
            </>
          ) : (
            <form
              onSubmit={(e) => {
                const data = form(e);
                void run(async () => {
                  await api("security/mfa/disable", "POST", {
                    password: data.get("password"),
                    code: data.get("code"),
                  });
                  onSignOut();
                });
              }}
            >
              <label>
                رمز فعلی برای غیرفعال‌سازی MFA
                <input
                  name="password"
                  type="password"
                  required
                  autoComplete="current-password"
                />
              </label>
              <label>
                کد MFA یا پشتیبان
                <input
                  name="code"
                  required
                  maxLength={16}
                  autoComplete="one-time-code"
                />
              </label>
              <button className="danger" disabled={busy}>
                غیرفعال‌سازی MFA و خروج
              </button>
            </form>
          )}
        </>
      )}
    </section>
  );
}

export function PolicyEditor({
  api,
  user,
  onSaved,
}: {
  api: Api;
  user: { name: string; security: SecurityPolicy; serviceAccess: Grant[] };
  onSaved: () => Promise<void>;
}) {
  const { busy, run, feedback } = useOperation();
  const services = [
    "tunnels.publish",
    "users.manage",
    "roles.manage",
    "tunnels.view",
    "tunnels.manage",
    "statistics.view",
  ];
  return (
    <>
      {feedback}
      <form
        onSubmit={(e) => {
          const data = form(e);
          const nullableNumber = (name: string) =>
            data.get(name) === "" ? null : Number(data.get(name));
          void run(async () => {
            await api(
              "users/" + encodeURIComponent(user.name) + "/security",
              "PUT",
              {
                policy: {
                  allowedIps: String(data.get("ips"))
                    .split(/[\s,;]+/)
                    .filter(Boolean),
                  maximumActiveTokens: Number(data.get("maximum")),
                  tokenLifetimeMinutes: nullableNumber("lifetime"),
                  idleTimeoutMinutes: nullableNumber("idle"),
                },
                access: services
                  .filter((service) => data.get("grant:" + service) === "on")
                  .map((service) => ({
                    service,
                    expires: expiry(data.get("expiry:" + service)),
                  })),
              },
            );
            await onSaved();
          });
        }}
      >
        <label>
          IP و CIDR مجاز؛ خالی یعنی همه
          <textarea
            name="ips"
            dir="ltr"
            defaultValue={user.security.allowedIps.join("\n")}
            rows={3}
          />
        </label>
        <label>
          حداکثر توکن فعال
          <input
            name="maximum"
            type="number"
            min={1}
            max={10000}
            required
            defaultValue={user.security.maximumActiveTokens}
          />
        </label>
        <label>
          عمر JWT به دقیقه؛ خالی یعنی نامحدود
          <input
            name="lifetime"
            type="number"
            min={1}
            defaultValue={user.security.tokenLifetimeMinutes ?? ""}
          />
        </label>
        <label>
          مهلت بی‌فعالیتی به دقیقه؛ خالی یعنی نامحدود
          <input
            name="idle"
            type="number"
            min={1}
            defaultValue={user.security.idleTimeoutMinutes ?? ""}
          />
        </label>
        <fieldset>
          <legend>دسترسی سرویس و تاریخ انقضا</legend>
          <p>
            تاریخ‌ها بر اساس زمان محلی دستگاه هستند. تاریخ خالی یعنی بدون انقضا.
            دسترسی منقضی، مجوز همان سرویس از نقش‌ها را هم محدود می‌کند.
          </p>
          {services.map((service) => {
            const grant = user.serviceAccess.find((g) => g.service === service);
            return (
              <div key={service}>
                <label className="check">
                  <input
                    type="checkbox"
                    name={"grant:" + service}
                    defaultChecked={!!grant}
                  />
                  {service}
                </label>
                <label>
                  انقضای {service}
                  <input
                    type="datetime-local"
                    name={"expiry:" + service}
                    defaultValue={localDate(grant?.expires)}
                  />
                </label>
              </div>
            );
          })}
        </fieldset>
        <p>ذخیره سیاست، تمام نشست‌ها و تونل‌های این کاربر را می‌بندد.</p>
        <button className="primary" disabled={busy}>
          ذخیره سیاست امنیتی
        </button>
      </form>
    </>
  );
}

type Ban = {
  ip: string;
  until: string;
  user?: string;
  url?: string;
  httpMethod?: string;
};
export function BansPanel({ api }: { api: Api }) {
  const { busy, run, feedback } = useOperation();
  const [bans, setBans] = useState<{ login: Ban[]; antiDos: Ban[] }>({
    login: [],
    antiDos: [],
  });
  const refresh = async () => setBans(await api("security/bans"));
  useEffect(() => {
    void run(refresh);
  }, []);
  return (
    <section className="card">
      <h2>IPهای مسدودشده</h2>
      {feedback}
      <button disabled={busy} onClick={() => void run(refresh)}>
        به‌روزرسانی فهرست مسدودی
      </button>
      {(
        [
          ["ورود", bans.login],
          ["AntiDos", bans.antiDos],
        ] as const
      ).map(([title, list]) => (
        <div key={title}>
          <h3>{title}</h3>
          {!list.length && <p>مسدودی فعالی وجود ندارد.</p>}
          {list.map((ban, index) => (
            <article key={index} className="role-card">
              <p dir="ltr">
                {ban.ip} {ban.user} {ban.httpMethod} {ban.url}
              </p>
              <p>تا {new Date(ban.until).toLocaleString("fa-IR")}</p>
              <button
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    await api("security/unban", "POST", { ip: ban.ip });
                    await refresh();
                  })
                }
              >
                آزادسازی {ban.ip}
              </button>
            </article>
          ))}
        </div>
      ))}
    </section>
  );
}

export function UserSessions({
  api,
  name,
  onRevoked,
}: {
  api: Api;
  name: string;
  onRevoked: () => Promise<void>;
}) {
  const { busy, run, feedback } = useOperation();
  const [sessions, setSessions] = useState<
    {
      id: string;
      label: string;
      ip: string;
      expires: string | null;
      lastActivity: string;
    }[]
  >([]);
  const path = "users/" + encodeURIComponent(name) + "/sessions";
  useEffect(() => {
    void run(async () => setSessions(await api(path)));
  }, [name]);
  return (
    <>
      {feedback}
      <ul>
        {sessions.map((session) => (
          <li key={session.id}>
            {session.label} · <code>{session.ip}</code> · آخرین فعالیت:{" "}
            {new Date(session.lastActivity).toLocaleString("fa-IR")} · انقضا:{" "}
            {session.expires
              ? new Date(session.expires).toLocaleString("fa-IR")
              : "نامحدود"}
          </li>
        ))}
      </ul>
      {!sessions.length && <p>نشست فعالی وجود ندارد.</p>}
      <button
        className="danger"
        disabled={busy}
        onClick={() =>
          void run(async () => {
            await api(path, "DELETE");
            await onRevoked();
          })
        }
      >
        بستن تمام نشست‌های کاربر
      </button>
    </>
  );
}
