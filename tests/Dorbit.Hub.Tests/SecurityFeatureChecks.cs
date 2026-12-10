using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Dorbit.Hub;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

internal static class SecurityFeatureChecks
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
        public void Advance(int minutes) => Now = Now.AddMinutes(minutes);
    }

    private sealed class Delivery : INotificationService
    {
        public string Code = "";
        public string Channel = "";
        public Task SendSmsAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct)
        {
            if (template != "otp")
                throw new Exception("Wrong logical template.");
            Channel = "mobile";
            Code = args[0];
            return Task.CompletedTask;
        }
        public Task SendEmailAsync(string email, string subject, string text, string? html, CancellationToken ct)
        {
            Channel = "email";
            Code = Regex.Match(text, "[0-9]{6}").Value;
            return Task.CompletedTask;
        }
    }

    private sealed class Sms(string name, bool fails, List<string> calls) : ISmsProvider
    {
        public string Name => name;
        public bool Enabled => true;
        public bool Configured => true;
        public int Priority => name == "first" ? 1 : 2;
        public Task SendAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct)
        {
            calls.Add(name);
            return fails ? Task.FromException(new NotificationException("Rejected")) : Task.CompletedTask;
        }
    }

    private sealed class ProviderHttp : HttpMessageHandler
    {
        public string Body = "";
        public string Url = "";
        public string Response = "";
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Url = request.RequestUri!.AbsoluteUri;
            Body = await request.Content!.ReadAsStringAsync(ct);
            return new(HttpStatusCode.OK)
            {
                Content = new StringContent(Response, Encoding.UTF8, "application/json")
            };
        }
    }

    public static async Task RunAsync(string directory, Action<bool, string> check, CancellationToken ct)
    {
        var data = Path.Combine(directory, "security-features");
        Directory.CreateDirectory(data);
        var previousStore = Path.Combine(data, "previous-users.json");
        File.WriteAllText(previousStore, "[]");
        var previousRejected = false;
        try
        {
            _ = new UserStore(previousStore);
        }
        catch (InvalidDataException) { previousRejected = true; }
        check(previousRejected && File.ReadAllText(previousStore) == "[]", "Previous store formats are rejected without migration or overwriting data");
        var clock = new Clock();
        var options = new SecurityOptions { MaximumActiveTokens = 2, IdleTimeoutMinutes = 1, TokenLifetimeMinutes = 3 };
        var users = new UserStore(Path.Combine(data, "users.json"), options);
        users.Upsert("alice", "Alice-password-123", 2, true);
        var guard = new LoginGuard(clock, options);
        var totp = new TotpService(users, DataProtectionProvider.Create(new DirectoryInfo(Path.Combine(data, "keys"))), clock);
        var auth = new AuthenticationService(data, users, guard, clock, options, totp);
        var first = auth.Issue(users.Find("alice")!, "198.51.100.1");
        var second = auth.Issue(users.Find("alice")!, "198.51.100.1");
        bool Rejected(Action work)
        {
            try
            {
                work();
                return false;
            }
            catch (ArgumentException) { return true; }
        }
        check(Rejected(() => auth.Issue(users.Find("alice")!, "198.51.100.1")), "Per-user active JWT cap is enforced");
        check(Rejected(() => auth.Issue(users.Find("alice")!, "198.51.100.1", unlimited: true)), "Unlimited token cannot bypass a finite user policy");
        auth.Revoke("alice", second.Session.Id);
        check(Rejected(() => auth.Issue(users.Find("alice")!, "198.51.100.1", lifetimeMinutes: 4)), "Manual JWT lifetime cannot exceed user maximum");
        clock.Advance(1);
        check(auth.Validate(first.Token) is null && !auth.IsActive(first.Session.Id), "Idle expiry rejects HTTP and active-token checks at the deadline");
        auth.RevokeAll("alice");
        var touched = auth.Issue(users.Find("alice")!, "198.51.100.1");
        clock.Now = clock.Now.AddSeconds(40);
        auth.Validate(touched.Token, touch: false);
        clock.Now = clock.Now.AddSeconds(21);
        check(auth.Validate(touched.Token) is null, "Background validation cannot extend the idle deadline");

        users.UpdateSecurity("alice", new()
        {
            MaximumActiveTokens = 2,
            IdleTimeoutMinutes = null,
            TokenLifetimeMinutes = null,
            AllowedIps = ["198.51.100.0/24", "2001:db8::/32"]
        }, [new("tunnels.publish", clock.Now.AddMinutes(1))]);
        var unlimited = auth.Issue(users.Find("alice")!, "198.51.100.1", unlimited: true);
        check(!new JwtSecurityTokenHandler().ReadJwtToken(unlimited.Token).Payload.ContainsKey("exp"), "Unlimited JWT has no artificial expiry claim");
        check(auth.Validate(unlimited.Token, "198.51.101.1") is null && auth.Validate(unlimited.Token, "::ffff:198.51.100.99") is not null,
            "User CIDR rules apply to JWT use, including IPv4-mapped addresses");
        check(IpRules.Allows(["2001:db8::/32"], "2001:db8:1::1") && !IpRules.Allows(["2001:db8::/32"], "2001:db9::1") &&
            Rejected(() => IpRules.Validate(["10.0.0.0/33"])), "IPv6 CIDR and invalid-prefix validation");
        check(auth.Login("alice", "Alice-password-123", "203.0.113.1").User is null, "User IP restriction applies to password login");
        clock.Advance(1);
        check(!auth.CanPublish(users.Find("alice")!), "Service access expires independently of an unlimited JWT");
        clock.Advance(1441);
        check(auth.Validate(unlimited.Token, "198.51.100.1") is not null, "Explicit unlimited JWT survives past the normal 24-hour lifetime");
        var roles = new RoleStore(data);
        users.AssignRoles("alice", ["operator"], [new("operator", clock.Now.AddMinutes(1))]);
        check(roles.Effective(users.Find("alice")!, clock.Now).Contains("statistics.view") &&
            !roles.Effective(users.Find("alice")!, clock.Now.AddMinutes(1)).Contains("statistics.view"), "Role grants expire without waiting for token expiry");
        users.Upsert("alice", null, 2, false);
        check(auth.Validate(unlimited.Token) is null && auth.Login("alice", "Alice-password-123", "198.51.100.1").User is null, "Disabling a user blocks existing tokens and new logins");
        users.Upsert("alice", null, 2, true);
        users.UpdateSecurity("alice", new()
        {
            MaximumActiveTokens = 5,
            IdleTimeoutMinutes = null
        }, [new("tunnels.publish", null)]);

        check(TotpService.Code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082", "TOTP matches the RFC 6238 SHA-1 test vector (six digits)");
        var setup = totp.Begin(users.Find("alice")!, "Alice-password-123");
        var codes = totp.Enable("alice", TotpService.Code(setup.Secret, clock.Now.ToUnixTimeSeconds() / 30));
        check(codes.Length == 10 && !File.ReadAllText(Path.Combine(data, "users.json")).Contains(setup.Secret), "MFA stores an encrypted seed and returns ten recovery codes");
        check(auth.Login("alice", "Alice-password-123", "198.51.100.1").User is null, "Password login cannot bypass MFA");
        clock.Now = clock.Now.AddSeconds(30);
        var code = TotpService.Code(setup.Secret, clock.Now.ToUnixTimeSeconds() / 30);
        check(auth.Login("alice", "Alice-password-123", "198.51.100.1", code).User is not null &&
            auth.Login("alice", "Alice-password-123", "198.51.100.1", code).User is null, "TOTP login succeeds once and rejects replay");
        check(totp.Verify("alice", codes[0]) && !totp.Verify("alice", codes[0]) &&
            !File.ReadAllText(Path.Combine(data, "users.json")).Contains(codes[1]), "Recovery codes are hashed and single-use");

        var delivery = new Delivery();
        var otp = new OtpService(users, delivery, totp, clock, options, NullLogger<OtpService>.Instance);
        var contact = await otp.RequestContactAsync(users.Find("alice")!, "email", "Alice@example.com", ct);
        check(users.Find("alice")!.Email is null, "Unverified contact is not available for password recovery");
        check(Rejected(() => otp.ConfirmContact("admin", contact, delivery.Code)), "OTP is bound to the requesting user");
        otp.ConfirmContact("alice", contact, delivery.Code);
        check(users.Find("alice")!.Email == "alice@example.com" && Rejected(() => otp.ConfirmContact("alice", contact, delivery.Code)),
            "Contact OTP verifies once and persists the normalized address");
        clock.Advance(1);
        var mobile = await otp.RequestContactAsync(users.Find("alice")!, "mobile", "09121234567", ct);
        otp.ConfirmContact("alice", mobile, delivery.Code);
        check(users.Find("alice")!.Mobile == "+989121234567" && delivery.Channel == "mobile", "Mobile OTP uses the logical sms template and normalizes Iranian numbers");
        clock.Advance(1);
        var recovery = await otp.RequestRecoveryAsync("alice", "email", ct);
        var recoveryCode = delivery.Code;
        check(Rejected(() => otp.Recover(recovery, recoveryCode, "Recovered-password-123", null)), "OTP password recovery does not bypass enabled MFA");
        var beforeRecovery = auth.Issue(users.Find("alice")!, "198.51.100.1");
        otp.Recover(recovery, recoveryCode, "Recovered-password-123", codes[1]);
        check(users.Authenticate("alice", "Recovered-password-123") is not null && auth.Validate(beforeRecovery.Token) is null &&
            Rejected(() => otp.Recover(recovery, recoveryCode, "Another-password-123", codes[2])), "Password recovery rotates credentials, invalidates sessions and consumes its OTP");
        clock.Advance(1);
        var expired = await otp.RequestContactAsync(users.Find("alice")!, "email", "next@example.com", ct);
        clock.Advance(5);
        check(Rejected(() => otp.ConfirmContact("alice", expired, delivery.Code)), "OTP expires at its configured deadline");
        var limited = await otp.RequestContactAsync(users.Find("alice")!, "email", "limit@example.com", ct);
        var goodCode = delivery.Code;
        var wrongCode = goodCode == "000000" ? "000001" : "000000";
        for (var i = 0; i < options.OtpAttempts; i++)
            Rejected(() => otp.ConfirmContact("alice", limited, wrongCode));
        check(Rejected(() => otp.ConfirmContact("alice", limited, goodCode)), "OTP attempt cap remains effective even for the correct code");
        var anonymous = await otp.RequestRecoveryAsync("unknown", "email", ct);
        check(anonymous.Length == 32, "Unknown recovery account returns an indistinguishable challenge identifier");

        var limiter = new AntiDos(clock, new()
        {
            SensitiveRequests = 2
        }, NullLogger<AntiDos>.Instance);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.1");
        context.Request.Method = "POST";
        context.SetEndpoint(new RouteEndpoint(_ => Task.CompletedTask, RoutePatternFactory.Parse("/api/users/{name}"), 0, EndpointMetadataCollection.Empty, "Users"));
        context.Request.Path = "/api/users/alice";
        check(limiter.Check(context) == 0, "AntiDos admits requests within quota");
        context.Request.Path = "/API/USERS/bob";
        check(limiter.Check(context) == 0 && limiter.Check(context) == 300 && limiter.Bans().Length == 1, "AntiDos cannot be evaded by changing route values or URL case");
        context.Request.Method = "DELETE";
        check(limiter.Check(context) == 0, "AntiDos keys include HTTP method");
        limiter.Unban("198.51.100.1");
        context.Request.Method = "POST";
        check(limiter.Check(context) == 0, "Administrator can release AntiDos IP bans");
        for (var i = 0; i < 10; i++)
            guard.Attempt("bob", "198.51.100.2", () => new(null, null, null));
        check(guard.Bans().Any(b => b.Ip == "198.51.100.2"), "Login bans can be listed");
        guard.Unban("198.51.100.2");
        check(!guard.Bans().Any(b => b.Ip == "198.51.100.2"), "Releasing an IP clears its login and username bans");
        await CheckProviders(check, ct);
        await CheckApi(Path.Combine(data, "api"), check, ct);
    }

    private static async Task CheckProviders(Action<bool, string> check, CancellationToken ct)
    {
        var calls = new List<string>();
        var service = new NotificationService([new Sms("second", false, calls), new Sms("first", true, calls)], [], NullLogger<NotificationService>.Instance);
        await service.SendSmsAsync("+989121234567", "otp", ["123456"], ct);
        check(calls.SequenceEqual(["first", "second"]), "Enabled providers run in priority order and fail over on rejection");
        var settings = new NotificationOptions
        {
            Melipayamak = new() { Enabled = true, Username = "user", Password = "secret", Templates = new() { ["otp"] = "1234" } },
            Kavenegar = new() { Enabled = true, ApiKey = "secret", Templates = new() { ["otp"] = "5678" } },
            SendGrid = new() { Enabled = true, ApiKey = "secret", From = "sender@example.com" }
        };
        var handler = new ProviderHttp { Response = """{"RetStatus":1,"Value":"123456789"}""" };
        using var http = new HttpClient(handler);
        await new MelipayamakProvider(settings, http).SendAsync("+989121234567", "otp", ["123456", "test"], ct);
        check(handler.Url.EndsWith("/SendSMS/BaseServiceNumber") && handler.Body.Contains("bodyId=1234") && handler.Body.Contains("text=123456%3Btest"),
            "Melipayamak maps template ID and serializes positional arguments");
        handler.Response = """{"return":{"status":200},"entries":[]}""";
        await new KavenegarProvider(settings, http).SendAsync("+989121234567", "otp", ["123456", "test"], ct);
        check(handler.Url.EndsWith("/verify/lookup.json") && handler.Body.Contains("template=5678") && handler.Body.Contains("token2=test"),
            "Kavenegar maps its own template ID and named token slots");
        handler.Response = "{}";
        await new SendGridProvider(settings, http).SendAsync("recipient@example.com", "Subject", "Text body", "<b>HTML</b>", ct);
        using var json = JsonDocument.Parse(handler.Body);
        check(json.RootElement.GetProperty("content").GetArrayLength() == 2 && json.RootElement.GetProperty("personalizations")[0].GetProperty("to")[0].GetProperty("email").GetString() == "recipient@example.com",
            "SendGrid sends recipient, plain text and optional HTML with the v3 API");
    }

    private static async Task CheckApi(string data, Action<bool, string> check, CancellationToken ct)
    {
        await using var app = HubServer.Create(new("http://127.0.0.1:0", data, TrustedProxy: "127.0.0.1", Security: new()
        {
            AntiDosRequests = 3
        }));
        var users = app.Services.GetRequiredService<UserStore>();
        var auth = app.Services.GetRequiredService<AuthenticationService>();
        users.ChangePassword("admin", "admin", "Api-admin-password-123");
        users.Upsert("alice", "Api-alice-password-123", 1, true);
        users.UpdateSecurity("alice", new()
        {
            AllowedIps = ["198.51.100.0/24"]
        }, [new("tunnels.publish", null)]);
        var admin = auth.Issue(users.Find("admin")!, "127.0.0.1");
        var alice = auth.Issue(users.Find("alice")!, "198.51.100.1");
        await app.StartAsync(ct);
        using var http = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = new Uri(app.Urls.Single()) };
        async Task<HttpResponseMessage> Request(HttpMethod method, string path, string token, string ip, object? body = null)
        {
            using var request = new HttpRequestMessage(method, path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Add("X-Forwarded-For", ip);
            if (body is not null)
                request.Content = JsonContent.Create(body);
            return await http.SendAsync(request, ct);
        }
        using (var allowed = await Request(HttpMethod.Get, "/api/security/profile", alice.Token, "198.51.100.1"))
        using (var denied = await Request(HttpMethod.Get, "/api/security/profile", alice.Token, "203.0.113.1"))
            check(allowed.IsSuccessStatusCode && denied.StatusCode == HttpStatusCode.Forbidden, "Trusted nginx source IP is enforced on authenticated API use");
        using (var denied = await Request(HttpMethod.Put, "/api/users/admin/security", alice.Token, "198.51.100.1", new
        {
            policy = new UserSecurityPolicy(),
            access = Array.Empty<AccessGrant>()
        }))
            check(denied.StatusCode == HttpStatusCode.Forbidden, "Regular users cannot change security policy");
        using (var denied = await Request(HttpMethod.Get, "/api/security/bans", alice.Token, "198.51.100.1"))
            check(denied.StatusCode == HttpStatusCode.Forbidden, "Ban management is restricted to administrators");
        using (var sessions = await Request(HttpMethod.Get, "/api/users/alice/sessions", admin.Token, "127.0.0.1"))
            check(sessions.IsSuccessStatusCode && (await sessions.Content.ReadAsStringAsync(ct)).Contains(alice.Session.Id), "Administrator can inspect another user's active sessions");
        using (var logout = await Request(HttpMethod.Post, "/api/logout-all", alice.Token, "198.51.100.1"))
            check(logout.IsSuccessStatusCode && auth.Validate(alice.Token) is null, "Logout-all revokes the current session and other devices");
        using (var update = await Request(HttpMethod.Put, "/api/users/alice/security", admin.Token, "127.0.0.1",
            new
            {
                policy = new UserSecurityPolicy { MaximumActiveTokens = 1, TokenLifetimeMinutes = null },
                access = new[] { new AccessGrant("tunnels.publish", DateTimeOffset.UtcNow.AddDays(1)) }
            }))
            check(update.IsSuccessStatusCode && users.Find("alice")!.Security.TokenLifetimeMinutes is null, "Security policy and per-service expiry can be saved through API");
        using (var oldCreate = await Request(HttpMethod.Post, "/api/users/create", admin.Token, "127.0.0.1", new
        {
            name = "legacy",
            maxTunnels = 1
        }))
            check(oldCreate.StatusCode == HttpStatusCode.MethodNotAllowed, "Removed user-creation alias is unavailable");
        using (var oldBody = await Request(HttpMethod.Post, "/api/users", admin.Token, "127.0.0.1", new
        {
            name = "legacy",
            password = "Legacy-password-123",
            maxTunnels = 1
        }))
            check(oldBody.StatusCode == HttpStatusCode.BadRequest, "Obsolete password-in-create payload is rejected");
        for (var i = 0; i < 3; i++)
        {
            using var allowed = await Request(HttpMethod.Get, "/api/security/bans", admin.Token, "127.0.0.1");
            check(allowed.IsSuccessStatusCode, "Actual API request admitted before AntiDos threshold " + i);
        }
        using (var blocked = await Request(HttpMethod.Get, "/api/security/bans?vary=1", admin.Token, "127.0.0.1"))
            check(blocked.StatusCode == HttpStatusCode.TooManyRequests && blocked.Headers.RetryAfter is not null, "Actual API filter returns 429 and Retry-After independently of query strings");
        using (var another = await Request(HttpMethod.Get, "/api/security/bans", admin.Token, "192.0.2.1"))
            check(another.IsSuccessStatusCode && (await another.Content.ReadAsStringAsync(ct)).Contains("/api/security/bans"), "Another IP can inspect the blocked endpoint metadata");
        using (var released = await Request(HttpMethod.Post, "/api/security/unban", admin.Token, "192.0.2.1", new
        {
            ip = "127.0.0.1"
        }))
            check(released.IsSuccessStatusCode, "Administrator can release a ban through API");
        using (var again = await Request(HttpMethod.Get, "/api/security/bans", admin.Token, "127.0.0.1"))
            check(again.IsSuccessStatusCode, "Released IP can access the formerly blocked endpoint");
        await app.StopAsync(ct);
    }
}
