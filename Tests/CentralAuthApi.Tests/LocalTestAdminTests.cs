using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using CentralAuthApi.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.AspNetCore.Hosting.Server;
using Xunit;

namespace CentralAuthApi.Tests;

/// <summary>Host with a chosen environment. Dev variant points at an UNREACHABLE SQL Server so any DB access fails.</summary>
public sealed class LocalTestApp : WebApplicationFactory<Program>
{
    public const string Secret = "local-only-Test#Pass1";
    private readonly string _env; private readonly bool _enabled; private readonly string? _password; private readonly bool _unreachableDb;
    private readonly string _dbFile = Path.Combine(Path.GetTempPath(), $"lt-tests-{Guid.NewGuid():N}.db");

    public LocalTestApp(string env, bool enabled = true, string? password = Secret, bool unreachableDb = false)
    { _env = env; _enabled = enabled; _password = password; _unreachableDb = unreachableDb; }

    protected override void ConfigureWebHost(IWebHostBuilder b)
    {
        b.UseEnvironment(_env);
        b.UseSetting("Jwt:Key", "test-jwt-key-test-jwt-key-test-jwt-key!!");
        b.UseSetting("Cors:AllowedOrigins:0", "http://localhost:3000");
        b.UseSetting("LocalTestAuth:Enabled", _enabled.ToString());
        if (_password != null) b.UseSetting("LocalTestAuth:Password", _password);
        b.UseSetting("LocalTestAuth:EnabledApps:0", "hiring");
        b.UseSetting("LocalTestAuth:EnabledApps:1", "centraladmin");
        b.ConfigureServices(s =>
        {
            s.RemoveAll<DbContextOptions<AuthDbContext>>();
            if (_unreachableDb)
                s.AddDbContext<AuthDbContext>(o => o.UseSqlServer("Server=127.0.0.1,1;Database=x;Connect Timeout=1;User Id=a;Password=b;Encrypt=False"));
            else
                s.AddDbContext<AuthDbContext>(o => o.UseSqlite($"Data Source={_dbFile}"));
            // TestServer has no socket: simulate the connection endpoints (overridable per request).
            s.AddTransient<IStartupFilter, FakeConnectionFilter>();
        });
    }
    public void InitDb() { using var sc = Services.CreateScope(); sc.ServiceProvider.GetRequiredService<AuthDbContext>().Database.EnsureCreated(); }

    sealed class FakeConnectionFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (ctx, nxt) =>
            {
                var remote = ctx.Request.Headers["X-Test-Remote"].ToString();
                ctx.Connection.RemoteIpAddress = System.Net.IPAddress.Parse(string.IsNullOrEmpty(remote) ? "127.0.0.1" : remote);
                ctx.Connection.LocalIpAddress = System.Net.IPAddress.Loopback;
                await nxt();
            });
            next(app);
        };
    }

    protected override void Dispose(bool d) { base.Dispose(d); try { File.Delete(_dbFile); } catch { } }
}

public class LocalTestAdminTests
{
    const string Code = "AG00009999";

    static HttpClient Client(LocalTestApp app, string host = "localhost") =>
        app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri($"http://{host}"), HandleCookies = false, AllowAutoRedirect = false });

    static HttpRequestMessage Req(HttpMethod m, string path, object? body = null, string? origin = "http://localhost:3000", string? cookie = null, string? bearer = null, string? remote = null)
    {
        var r = new HttpRequestMessage(m, path);
        if (body != null) r.Content = JsonContent.Create(body);
        if (origin != null) r.Headers.Add("Origin", origin);
        r.Headers.Add("X-CSRF-Guard", "1");
        if (cookie != null) r.Headers.Add("Cookie", $"oneapp_rt={cookie}");
        if (bearer != null) r.Headers.Authorization = new("Bearer", bearer);
        if (remote != null) r.Headers.Add("X-Test-Remote", remote);
        return r;
    }

    static string? CookieValue(HttpResponseMessage res) =>
        res.Headers.TryGetValues("Set-Cookie", out var v) ? v.FirstOrDefault(c => c.StartsWith("oneapp_rt="))?.Split(';')[0][10..] : null;

    static Task<HttpResponseMessage> Login(HttpClient c, string pw = LocalTestApp.Secret, bool? rm = null, string? origin = "http://localhost:3000", string? remote = null) =>
        c.SendAsync(Req(HttpMethod.Post, "/auth/login", rm == null ? new { email = Code, password = pw } : new { email = Code, password = pw, rememberMe = rm }, origin, remote: remote));

    // ───────────── success path: Development + localhost ─────────────

    [Fact]
    public async Task Dev_localhost_login_issues_admin_token_without_any_database()
    {
        using var app = new LocalTestApp("Development", unreachableDb: true);   // any DB touch would fail
        var c = Client(app);
        var res = await Login(c);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var body = await res.Content.ReadFromJsonAsync<JsonElement>();
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(body.GetProperty("token").GetString());
        Assert.Equal("true", jwt.Claims.First(x => x.Type == "is_admin").Value);
        Assert.Equal("Local Test Admin", jwt.Claims.First(x => x.Type == "name").Value);
        Assert.Equal("AG00009999", jwt.Claims.First(x => x.Type == "username").Value);
        Assert.Contains("centraladmin", jwt.Claims.First(x => x.Type == "enabled_apps").Value);
        Assert.False(body.TryGetProperty("refreshToken", out _));
    }

    [Fact]
    public async Task Wrong_password_is_rejected_and_never_falls_through_to_the_database()
    {
        using var app = new LocalTestApp("Development", unreachableDb: true);
        var res = await Login(Client(app), "nope");
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Remember_me_persistent_login_refresh_and_manual_logout()
    {
        using var app = new LocalTestApp("Development", unreachableDb: true);
        var c = Client(app);

        var res = await Login(c);               // remember-me defaults to ON
        var set = res.Headers.GetValues("Set-Cookie").Single(x => x.StartsWith("oneapp_rt=")).ToLowerInvariant();
        Assert.Contains("httponly", set); Assert.Contains("max-age=", set); Assert.Contains("path=/auth", set);
        var cookie = CookieValue(res)!;

        // refresh (session restore / token expiry): new access token, slid cookie, no DB
        var r1 = await c.SendAsync(Req(HttpMethod.Post, "/auth/refresh", cookie: cookie));
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        var b1 = await r1.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(b1.GetProperty("isAdmin").GetBoolean());
        Assert.Contains("centraladmin", b1.GetProperty("enabledApps").EnumerateArray().Select(x => x.GetString()));
        var cookie2 = CookieValue(r1)!;

        // tampered / foreign tokens are refused
        var bad = await c.SendAsync(Req(HttpMethod.Post, "/auth/refresh", cookie: cookie2[..^3] + "AAA"));
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);

        // logout clears the cookie; the CSRF guard still applies
        var lo = await c.SendAsync(Req(HttpMethod.Post, "/auth/logout", cookie: cookie2));
        Assert.Equal(HttpStatusCode.OK, lo.StatusCode);
        Assert.Contains("oneapp_rt=;", string.Join("|", lo.Headers.GetValues("Set-Cookie")));
    }

    [Fact]
    public async Task Remember_me_off_gives_a_browser_session_cookie()
    {
        using var app = new LocalTestApp("Development", unreachableDb: true);
        var res = await Login(Client(app), rm: false);
        var set = res.Headers.GetValues("Set-Cookie").Single(x => x.StartsWith("oneapp_rt=")).ToLowerInvariant();
        Assert.DoesNotContain("max-age", set); Assert.DoesNotContain("expires", set);
    }

    [Fact]
    public async Task Admin_modules_are_served_from_isolated_fixtures_and_mutations_are_blocked()
    {
        using var app = new LocalTestApp("Development", unreachableDb: true);
        var c = Client(app);
        var tok = (await (await Login(c)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();

        var users = await c.SendAsync(Req(HttpMethod.Get, "/auth/admin/users", bearer: tok));
        Assert.Equal(HttpStatusCode.OK, users.StatusCode);
        Assert.Contains("Sample Employee One", await users.Content.ReadAsStringAsync());

        var pending = await c.SendAsync(Req(HttpMethod.Get, "/auth/pending-users", bearer: tok));
        Assert.Contains("Sample Pending User", await pending.Content.ReadAsStringAsync());

        var one = await c.SendAsync(Req(HttpMethod.Get, "/auth/admin/users/9001", bearer: tok));
        Assert.Equal(HttpStatusCode.OK, one.StatusCode);

        var approve = await c.SendAsync(Req(HttpMethod.Post, "/auth/users/9003/approve", new { isAdmin = false }, bearer: tok));
        Assert.Equal(HttpStatusCode.Forbidden, approve.StatusCode);
        var del = await c.SendAsync(Req(HttpMethod.Delete, "/auth/admin/users/1", bearer: tok));
        Assert.Equal(HttpStatusCode.Forbidden, del.StatusCode);
    }

    // ───────────── rejected: not localhost / not configured ─────────────

    [Theory]
    [InlineData("evil.example.com", null, "127.0.0.1")]          // non-local Host header
    [InlineData("localhost", "https://evil.example.com", "127.0.0.1")]   // non-local Origin
    [InlineData("localhost", null, "10.1.2.3")]                  // non-loopback client
    public async Task Dev_but_not_localhost_is_rejected(string host, string? origin, string remote)
    {
        using var app = new LocalTestApp("Development");       // sqlite DB so fall-through yields a clean 401
        app.InitDb();
        var res = await Login(Client(app, host), origin: origin ?? "http://localhost:3000", remote: remote);
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Theory]
    [InlineData(false, LocalTestApp.Secret)]   // disabled
    [InlineData(true, null)]                    // no password configured
    public async Task Dev_but_disabled_or_unconfigured_is_rejected(bool enabled, string? pw)
    {
        using var app = new LocalTestApp("Development", enabled, pw); app.InitDb();
        var res = await Login(Client(app));
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    // ───────────── production: always off, even on localhost ─────────────

    [Fact]
    public async Task Production_build_on_localhost_rejects_the_test_account_even_when_fully_configured()
    {
        using var app = new LocalTestApp("Production"); app.InitDb();
        var res = await Login(Client(app));
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
        Assert.Null(CookieValue(res));
        Assert.DoesNotContain("token", await res.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Production_refuses_a_test_token_and_test_refresh_cookie_minted_in_development()
    {
        string tok, cookie;
        using (var dev = new LocalTestApp("Development", unreachableDb: true))
        {
            var res = await Login(Client(dev));
            tok = (await res.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
            cookie = CookieValue(res)!;
        }
        using var prod = new LocalTestApp("Production"); prod.InitDb();
        var c = Client(prod);

        var api = await c.SendAsync(Req(HttpMethod.Get, "/auth/admin/users", bearer: tok));
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode);

        var rf = await c.SendAsync(Req(HttpMethod.Post, "/auth/refresh", cookie: cookie));
        Assert.Equal(HttpStatusCode.Unauthorized, rf.StatusCode);
    }
}

public class LocalTestNewModulesTests
{
    [Fact]
    public async Task Local_test_admin_reads_isolated_sample_data_for_both_modules_and_cannot_write()
    {
        using var app = new LocalTestApp("Development", unreachableDb: true);   // any DB access would fail
        var c = app.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("http://localhost") });
        var login = await c.PostAsJsonAsync("/auth/login", new { email = "AG00009999", password = LocalTestApp.Secret });
        var tok = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString();
        HttpRequestMessage R(HttpMethod m, string p, object? body = null) { var r = new HttpRequestMessage(m, p); r.Headers.Authorization = new("Bearer", tok); if (body != null) r.Content = JsonContent.Create(body); return r; }

        foreach (var p in new[] { "/software-domains", "/user-activity/users", "/user-activity/summary?from=2026-01-01", "/user-activity/modules" })
            Assert.Equal(HttpStatusCode.OK, (await c.SendAsync(R(HttpMethod.Get, p))).StatusCode);
        Assert.Contains("Sample CRM", await (await c.SendAsync(R(HttpMethod.Get, "/software-domains"))).Content.ReadAsStringAsync());

        foreach (var (m, p) in new[] { (HttpMethod.Post, "/software-domains"), (HttpMethod.Put, "/software-domains/9001"), (HttpMethod.Delete, "/software-domains/9001"), (HttpMethod.Post, "/user-activity/event"), (HttpMethod.Post, "/user-activity/launch") })
            Assert.Equal(HttpStatusCode.Forbidden, (await c.SendAsync(R(m, p, new { }))).StatusCode);
    }
}
