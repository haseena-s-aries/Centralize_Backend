using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using CentralAuthApi.Models;
using CentralAuthApi.Services;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CentralAuthApi.Tests;

public class PersistentLoginTests : IDisposable
{
    private readonly TestApp _app = new();
    public PersistentLoginTests() { _app.Init(); }
    public void Dispose() => _app.Dispose();

    private static string Code(JsonElement body) => body.GetProperty("code").GetString()!;

    // ───────────────────────── login & cookie ─────────────────────────

    [Fact]
    public async Task Login_sets_httponly_secure_samesite_cookie_scoped_to_auth_and_never_returns_refresh_token_in_body()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        var body = await b.LoginAsync();

        Assert.False(body.TryGetProperty("refreshToken", out _));
        var cookie = Assert.Single(b.LastSetCookies, c => c.StartsWith("oneapp_rt="));
        var lower = cookie.ToLowerInvariant();
        Assert.Contains("httponly", lower);
        Assert.Contains("secure", lower);
        Assert.Contains("samesite=lax", lower);
        Assert.Contains("path=/auth", lower);
        Assert.Contains("max-age=", lower);                       // persistent
        var maxAge = long.Parse(System.Text.RegularExpressions.Regex.Match(lower, @"max-age=(\d+)").Groups[1].Value);
        Assert.InRange(maxAge, TimeSpan.FromDays(29).TotalSeconds, TimeSpan.FromDays(30).TotalSeconds);

        // Access token carries the device-session id.
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(b.AccessToken);
        Assert.Contains(jwt.Claims, c => c.Type == "sid");
    }

    [Fact]
    public async Task Remember_me_is_on_by_default_and_off_gives_a_browser_session_cookie()
    {
        await _app.SeedUserAsync();

        var def = _app.NewBrowser();
        var d = await def.LoginAsync();                       // rememberMe omitted
        Assert.True(d.GetProperty("rememberMe").GetBoolean());
        Assert.Contains("max-age=", def.LastSetCookies[0].ToLowerInvariant());

        var off = _app.NewBrowser();
        var o = await off.LoginAsync(rememberMe: false);
        Assert.False(o.GetProperty("rememberMe").GetBoolean());
        var c = off.LastSetCookies[0].ToLowerInvariant();
        Assert.DoesNotContain("max-age=", c);
        Assert.DoesNotContain("expires=", c);                  // session cookie
        Assert.Contains("httponly", c);
    }

    [Fact]
    public async Task Only_a_hash_of_the_refresh_token_is_stored()
    {
        var u = await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var secret = b.RefreshCookie!.Split('.')[1];

        var s = await _app.WithDb(db => db.UserSessions.SingleAsync());
        Assert.NotEqual(secret, s.TokenHash);
        Assert.Equal(SessionService.Hash(secret), s.TokenHash);
        Assert.DoesNotContain(secret, s.TokenHash + s.PreviousTokenHash);
    }

    [Fact]
    public async Task Bad_credentials_and_unapproved_accounts_create_no_session()
    {
        await _app.SeedUserAsync("pending", approved: false);
        var b = _app.NewBrowser();
        var r1 = await b.SendAsync(HttpMethod.Post, "/auth/login", new { email = "pending", password = TestApp.Password });
        var r2 = await b.SendAsync(HttpMethod.Post, "/auth/login", new { email = "pending", password = "nope" });
        Assert.Equal(HttpStatusCode.Forbidden, r1.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, r2.StatusCode);
        Assert.Equal(0, await _app.WithDb(db => db.UserSessions.CountAsync()));
        Assert.Empty(b.LastSetCookies);
    }

    // ───────────────────── refresh, rotation, restoration ─────────────────────

    [Fact]
    public async Task Refresh_restores_a_session_from_the_cookie_alone_and_rotates_the_token()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var first = b.RefreshCookie;

        // "App restart": nothing in memory, only the cookie jar survives.
        b.AccessToken = null;
        var (status, body) = await b.RefreshAsync();

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("tester@example.com", body.GetProperty("email").GetString());
        Assert.Contains("hiring", body.GetProperty("enabledApps").EnumerateArray().Select(e => e.GetString()));
        Assert.False(body.TryGetProperty("refreshToken", out _));
        Assert.NotEqual(first, b.RefreshCookie);               // rotated
        Assert.Equal(1, (await _app.WithDb(db => db.UserSessions.SingleAsync())).RotationCount);

        // The restored access token really works against a protected endpoint.
        var list = await b.SendAsync(HttpMethod.Get, "/auth/sessions", withBearer: true);
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
    }

    [Fact]
    public async Task Refresh_reads_fresh_app_access_from_the_database()
    {
        var u = await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        await _app.WithDb(async db =>
        {
            db.UserAppAccesses.Add(new UserAppAccess { UserId = u.Id, AppKey = "travel", IsEnabled = true });
            await db.SaveChangesAsync();
            return 0;
        });
        var (_, body) = await b.RefreshAsync();
        var apps = body.GetProperty("enabledApps").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("travel", apps);
        var claim = new JwtSecurityTokenHandler().ReadJwtToken(b.AccessToken).Claims.First(c => c.Type == "enabled_apps").Value;
        Assert.Contains("travel", claim);
    }

    [Fact]
    public async Task Access_token_expires_and_refresh_issues_a_new_working_one()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var old = b.AccessToken;
        var oldExp = new JwtSecurityTokenHandler().ReadJwtToken(old).ValidTo;

        var (st, _) = await b.RefreshAsync();
        Assert.Equal(HttpStatusCode.OK, st);
        Assert.True(new JwtSecurityTokenHandler().ReadJwtToken(b.AccessToken).ValidTo >= oldExp);
        Assert.Equal(HttpStatusCode.OK, (await b.SendAsync(HttpMethod.Get, "/auth/sessions", withBearer: true)).StatusCode);
    }

    [Fact]
    public async Task Missing_or_malformed_cookie_is_a_401_not_a_server_error()
    {
        var b = _app.NewBrowser();
        var (s1, b1) = await b.RefreshAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, s1);
        Assert.Equal("NO_SESSION", Code(b1));

        var (s2, b2) = await b.RefreshAsync(cookieOverride: "garbage");
        Assert.Equal(HttpStatusCode.Unauthorized, s2);
        Assert.Equal("SESSION_INVALID", Code(b2));

        var (s3, b3) = await b.RefreshAsync(cookieOverride: $"{Guid.NewGuid():N}.{new string('a', 43)}");
        Assert.Equal(HttpStatusCode.Unauthorized, s3);
        Assert.Equal("SESSION_INVALID", Code(b3));
    }

    // ─────────────────────── sliding / absolute expiry ───────────────────────

    [Fact]
    public async Task Expiry_slides_forward_with_use()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var created = (await _app.WithDb(db => db.UserSessions.SingleAsync())).ExpiresAtUtc;

        _app.Time.Advance(TimeSpan.FromDays(20));
        Assert.Equal(HttpStatusCode.OK, (await b.RefreshAsync()).Status);
        var slid = (await _app.WithDb(db => db.UserSessions.SingleAsync())).ExpiresAtUtc;
        Assert.True(slid >= created.AddDays(19));

        // 20 + 20 days after login: a fixed 30-day expiry would have lapsed.
        _app.Time.Advance(TimeSpan.FromDays(20));
        Assert.Equal(HttpStatusCode.OK, (await b.RefreshAsync()).Status);
    }

    [Fact]
    public async Task Idle_longer_than_the_sliding_window_expires_the_session()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        _app.Time.Advance(TimeSpan.FromDays(31));

        var (st, body) = await b.RefreshAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, st);
        Assert.Equal("SESSION_EXPIRED", Code(body));
        Assert.Null(b.RefreshCookie);                          // cookie cleared
    }

    [Fact]
    public async Task Maximum_lifetime_caps_even_a_continuously_active_session()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();

        HttpStatusCode last = HttpStatusCode.OK;
        JsonElement lastBody = default;
        int rounds = 0;
        while (last == HttpStatusCode.OK && rounds < 12)
        {
            _app.Time.Advance(TimeSpan.FromDays(20));          // always inside the 30d window
            (last, lastBody) = await b.RefreshAsync();
            rounds++;
        }
        // 180d cap: 8 refreshes succeed (20..160), the 9th (day 180) fails.
        Assert.Equal(9, rounds);
        Assert.Equal(HttpStatusCode.Unauthorized, last);
        Assert.Equal("SESSION_EXPIRED", Code(lastBody));
    }

    [Fact]
    public async Task Without_remember_me_the_server_session_is_short_lived()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync(rememberMe: false);
        _app.Time.Advance(TimeSpan.FromHours(13));
        var (st, body) = await b.RefreshAsync(cookieOverride: b.RefreshCookie ?? "x");
        // cookie was a session cookie, we still hold it in the jar — server must refuse.
        Assert.Equal(HttpStatusCode.Unauthorized, st);
        Assert.Equal("SESSION_EXPIRED", Code(body));
    }

    // ───────────────── rotation safety: replay, races, theft ─────────────────

    [Fact]
    public async Task Replaying_the_just_rotated_token_inside_grace_succeeds_without_logging_out_or_re_rotating()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var t0 = b.RefreshCookie!;
        Assert.Equal(HttpStatusCode.OK, (await b.RefreshAsync()).Status);   // T0 -> T1
        var t1 = b.RefreshCookie!;

        // A second tab (or a retry) still holds T0.
        _app.Time.Advance(TimeSpan.FromSeconds(10));
        var (st, _) = await b.RefreshAsync(cookieOverride: t0);
        Assert.Equal(HttpStatusCode.OK, st);
        Assert.Empty(b.LastSetCookies);                         // browser's winning cookie untouched
        Assert.Equal(t1, b.RefreshCookie);

        // …and the winner's token keeps working.
        Assert.Equal(HttpStatusCode.OK, (await b.RefreshAsync()).Status);
    }

    [Fact]
    public async Task Reusing_an_old_token_after_grace_is_treated_as_theft_and_revokes_the_session()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var t0 = b.RefreshCookie!;
        await b.RefreshAsync();                                 // T0 -> T1
        var t1 = b.RefreshCookie!;

        _app.Time.Advance(TimeSpan.FromMinutes(10));
        var (st, body) = await b.RefreshAsync(cookieOverride: t0);
        Assert.Equal(HttpStatusCode.Unauthorized, st);
        Assert.Equal("SESSION_REVOKED", Code(body));

        // The legitimate holder of T1 is cut off too (the whole family is burned).
        var (st2, body2) = await b.RefreshAsync(cookieOverride: t1);
        Assert.Equal(HttpStatusCode.Unauthorized, st2);
        Assert.Equal("SESSION_REVOKED", Code(body2));
        Assert.Equal("token_reuse", (await _app.WithDb(db => db.UserSessions.SingleAsync())).RevokedReason);
    }

    [Fact]
    public async Task Concurrent_refreshes_with_the_same_cookie_never_log_the_user_out()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var start = b.RefreshCookie!;

        // 8 tabs fire at the same instant with the same cookie.
        var tasks = Enumerable.Range(0, 8).Select(_ =>
        {
            var tab = _app.NewBrowser();
            tab.RefreshCookie = start;
            return tab.RefreshAsync().ContinueWith(t => (tab, t.Result));
        }).ToArray();
        var results = await Task.WhenAll(tasks);

        Assert.All(results, r => Assert.Equal(HttpStatusCode.OK, r.Item2.Status));

        // Exactly one rotation happened; the cookie that won is valid and so is the session.
        var winners = results.Select(r => r.tab.RefreshCookie).Where(c => c != null && c != start).Distinct().ToList();
        Assert.Single(winners);
        var (st, _) = await b.RefreshAsync(cookieOverride: winners[0]);
        Assert.Equal(HttpStatusCode.OK, st);
    }

    // ─────────────────────────── CSRF / CORS ───────────────────────────

    [Fact]
    public async Task Refresh_without_the_csrf_header_is_rejected_and_does_not_end_the_session()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var cookie = b.RefreshCookie;

        b.SendCsrfHeader = false;
        var (st, body) = await b.RefreshAsync();
        Assert.Equal(HttpStatusCode.Forbidden, st);
        Assert.Equal("CSRF_FAILED", Code(body));
        Assert.Equal(cookie, b.RefreshCookie);                  // not cleared, not rotated

        b.SendCsrfHeader = true;
        Assert.Equal(HttpStatusCode.OK, (await b.RefreshAsync()).Status);
    }

    [Fact]
    public async Task Refresh_from_a_foreign_origin_is_rejected()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();

        b.Origin = "https://evil.example.net";
        var (st, body) = await b.RefreshAsync();
        Assert.Equal(HttpStatusCode.Forbidden, st);
        Assert.Equal("CSRF_FAILED", Code(body));
        Assert.Equal(0, await _app.WithDb(db => db.UserSessions.CountAsync(s => s.RotationCount > 0)));
    }

    [Fact]
    public async Task Logout_from_a_foreign_origin_does_not_end_the_session()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        b.Origin = "https://evil.example.net";
        Assert.Equal(HttpStatusCode.Forbidden, (await b.LogoutAsync()).StatusCode);
        Assert.Null((await _app.WithDb(db => db.UserSessions.SingleAsync())).RevokedAtUtc);
    }

    [Fact]
    public async Task Cors_preflight_allows_credentials_only_for_the_configured_origin()
    {
        var client = _app.CreateClient(new() { BaseAddress = new Uri("https://localhost") });

        HttpRequestMessage Pre(string origin) => new(HttpMethod.Options, "/auth/refresh")
        {
            Headers =
            {
                { "Origin", origin },
                { "Access-Control-Request-Method", "POST" },
                { "Access-Control-Request-Headers", "x-csrf-guard,content-type" },
            }
        };

        var ok = await client.SendAsync(Pre(TestApp.Origin));
        Assert.Equal(TestApp.Origin, ok.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Equal("true", ok.Headers.GetValues("Access-Control-Allow-Credentials").Single());

        var bad = await client.SendAsync(Pre("https://evil.example.net"));
        Assert.False(bad.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Cookie_is_not_sent_to_non_auth_paths_by_scope()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        Assert.Contains("path=/auth", b.LastSetCookies[0].ToLowerInvariant());
    }

    // ───────────────────── disabled, revoked, deleted ─────────────────────

    [Fact]
    public async Task Disabling_the_account_ends_the_session_at_next_refresh_and_clears_the_cookie()
    {
        var u = await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();

        await _app.WithDb(async db =>
        {
            (await db.Users.FindAsync(u.Id))!.IsApproved = false;   // e.g. edited directly in the DB
            await db.SaveChangesAsync();
            return 0;
        });

        var (st, body) = await b.RefreshAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, st);
        Assert.Equal("ACCOUNT_DISABLED", Code(body));
        Assert.Null(b.RefreshCookie);

        // Re-enabling does not resurrect the revoked session; a fresh login is required.
        await _app.WithDb(async db => { (await db.Users.FindAsync(u.Id))!.IsApproved = true; await db.SaveChangesAsync(); return 0; });
        var row = await _app.WithDb(db => db.UserSessions.SingleAsync());
        Assert.Equal("account_disabled", row.RevokedReason);
        Assert.NotNull(row.RevokedAtUtc);
    }

    [Fact]
    public async Task Admin_disable_endpoint_revokes_every_device_immediately()
    {
        var u = await _app.SeedUserAsync();
        var phone = _app.NewBrowser(); await phone.LoginAsync();
        var laptop = _app.NewBrowser(); await laptop.LoginAsync();

        var admin = _app.NewBrowser();
        var res = await admin.SendAsync(new HttpMethod("PATCH"), $"/auth/admin/users/{u.Id}/status", new { isApproved = false });
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);

        Assert.Equal(2, await _app.WithDb(db => db.UserSessions.CountAsync(s => s.RevokedReason == "account_disabled")));
        Assert.Equal("ACCOUNT_DISABLED", Code((await phone.RefreshAsync()).Body));
        Assert.Equal("ACCOUNT_DISABLED", Code((await laptop.RefreshAsync()).Body));
    }

    [Fact]
    public async Task Inactive_in_hr_master_is_treated_as_disabled()
    {
        await _app.SeedUserAsync("emp1", employeeId: "AG000001");
        await _app.WithDb(async db =>
        {
            db.EmployeeMasters.Add(new EmployeeMaster { EmployeeCode = "AG000001", Status = "Active" });
            await db.SaveChangesAsync(); return 0;
        });
        var b = _app.NewBrowser();
        // Login for employee-code users goes through the master record.
        await b.LoginAsync("AG000001");
        Assert.Equal(HttpStatusCode.OK, (await b.RefreshAsync()).Status);

        await _app.WithDb(async db =>
        {
            (await db.EmployeeMasters.SingleAsync()).Status = "Inactive";
            await db.SaveChangesAsync(); return 0;
        });
        Assert.Equal("ACCOUNT_DISABLED", Code((await b.RefreshAsync()).Body));
    }

    [Fact]
    public async Task Deleting_the_session_row_or_the_user_ends_the_session()
    {
        var u = await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        await _app.WithDb(async db => { db.UserSessions.RemoveRange(db.UserSessions); await db.SaveChangesAsync(); return 0; });
        var (st, body) = await b.RefreshAsync(cookieOverride: b.RefreshCookie);
        Assert.Equal(HttpStatusCode.Unauthorized, st);
        Assert.Equal("SESSION_INVALID", Code(body));

        // user deletion cascades
        var v = await _app.SeedUserAsync("other");
        var c = _app.NewBrowser(); await c.LoginAsync("other");
        await _app.WithDb(async db => { db.Users.Remove((await db.Users.FindAsync(v.Id))!); await db.SaveChangesAsync(); return 0; });
        Assert.Equal(0, await _app.WithDb(db => db.UserSessions.CountAsync(s => s.UserId == v.Id)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.RefreshAsync()).Status);
    }

    [Fact]
    public async Task Password_reset_signs_out_every_device()
    {
        var u = await _app.SeedUserAsync();
        var b = _app.NewBrowser(); await b.LoginAsync();
        await _app.WithDb(async db => { (await db.Users.FindAsync(u.Id))!.IsOtpVerified = true; await db.SaveChangesAsync(); return 0; });

        var r = await b.SendAsync(HttpMethod.Post, "/auth/reset-password",
            new { email = "tester@example.com", newPassword = "N3wPassw0rd!", confirmPassword = "N3wPassw0rd!" });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("SESSION_REVOKED", Code((await b.RefreshAsync()).Body));
    }

    // ───────────────────── logout & device management ─────────────────────

    [Fact]
    public async Task Manual_logout_revokes_the_session_clears_the_cookie_and_cannot_be_refreshed()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var cookie = b.RefreshCookie!;

        var res = await b.LogoutAsync();
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Null(b.RefreshCookie);                           // Set-Cookie with empty value / expired
        Assert.Contains("expires=", b.LastSetCookies[0].ToLowerInvariant());
        Assert.Equal("logout", (await _app.WithDb(db => db.UserSessions.SingleAsync())).RevokedReason);

        // Even if something kept the old cookie, it is dead.
        var (st, body) = await b.RefreshAsync(cookieOverride: cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, st);
        Assert.Equal("SESSION_REVOKED", Code(body));
    }

    [Fact]
    public async Task Logout_is_idempotent_and_safe_without_a_session()
    {
        var b = _app.NewBrowser();
        Assert.Equal(HttpStatusCode.OK, (await b.LogoutAsync()).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await b.LogoutAsync()).StatusCode);
    }

    [Fact]
    public async Task Each_device_has_its_own_session_and_logging_one_out_leaves_the_others()
    {
        await _app.SeedUserAsync();
        var phone = _app.NewBrowser(); await phone.LoginAsync();
        var laptop = _app.NewBrowser(); await laptop.LoginAsync();
        Assert.Equal(2, await _app.WithDb(db => db.UserSessions.CountAsync(s => s.RevokedAtUtc == null)));

        await phone.LogoutAsync();
        Assert.Equal(HttpStatusCode.OK, (await laptop.RefreshAsync()).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.RefreshAsync(cookieOverride: "x")).Status);
    }

    [Fact]
    public async Task Logging_in_again_on_the_same_device_replaces_its_session()
    {
        await _app.SeedUserAsync();
        var b = _app.NewBrowser();
        await b.LoginAsync();
        var first = b.RefreshCookie!;
        await b.LoginAsync();
        Assert.Equal(1, await _app.WithDb(db => db.UserSessions.CountAsync(s => s.RevokedAtUtc == null)));
        Assert.Equal("SESSION_REVOKED", Code((await b.RefreshAsync(cookieOverride: first)).Body));
    }

    [Fact]
    public async Task Sessions_can_be_listed_and_one_device_revoked_by_the_owner_only()
    {
        await _app.SeedUserAsync();
        await _app.SeedUserAsync("mallory");
        var phone = _app.NewBrowser(); await phone.LoginAsync();
        var laptop = _app.NewBrowser(); await laptop.LoginAsync();
        var mallory = _app.NewBrowser(); await mallory.LoginAsync("mallory");

        var list = await (await laptop.SendAsync(HttpMethod.Get, "/auth/sessions", withBearer: true))
            .Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, list.GetArrayLength());
        Assert.Equal(1, list.EnumerateArray().Count(e => e.GetProperty("isCurrent").GetBoolean()));
        var other = list.EnumerateArray().First(e => !e.GetProperty("isCurrent").GetBoolean()).GetProperty("id").GetString();

        // someone else cannot revoke it
        Assert.Equal(HttpStatusCode.NotFound, (await mallory.SendAsync(HttpMethod.Delete, $"/auth/sessions/{other}", withBearer: true)).StatusCode);
        // owner can
        Assert.Equal(HttpStatusCode.OK, (await laptop.SendAsync(HttpMethod.Delete, $"/auth/sessions/{other}", withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.RefreshAsync()).Status);
        Assert.Equal(HttpStatusCode.OK, (await laptop.RefreshAsync()).Status);

        // unauthenticated is rejected
        Assert.Equal(HttpStatusCode.Unauthorized, (await _app.NewBrowser().SendAsync(HttpMethod.Get, "/auth/sessions")).StatusCode);
    }

    // ───────────────────────────── native ─────────────────────────────

    [Fact]
    public async Task Native_clients_get_the_refresh_token_in_the_body_and_no_cookie()
    {
        await _app.SeedUserAsync();
        var n = _app.NewNative();
        var body = await n.LoginAsync();
        Assert.Empty(n.LastSetCookies);
        Assert.False(string.IsNullOrEmpty(n.RefreshToken));

        var first = n.RefreshToken;
        var (st, _) = await n.RefreshAsync();
        Assert.Equal(HttpStatusCode.OK, st);
        Assert.NotEqual(first, n.RefreshToken);
        Assert.Empty(n.LastSetCookies);
    }

    [Fact]
    public async Task Native_client_whose_refresh_response_was_lost_can_retry_the_same_token()
    {
        await _app.SeedUserAsync();
        var n = _app.NewNative();
        await n.LoginAsync();
        var t0 = n.RefreshToken!;

        // Server rotates, but the response never reaches the phone (tunnel, airplane mode…).
        var lost = await n.SendAsync(HttpMethod.Post, "/auth/refresh", new { refreshToken = t0 });
        Assert.Equal(HttpStatusCode.OK, lost.StatusCode);   // body discarded; n.RefreshToken still T0

        _app.Time.Advance(TimeSpan.FromSeconds(30));
        var (st, _) = await n.RefreshAsync(nativeTokenOverride: t0);       // retries with T0
        Assert.Equal(HttpStatusCode.OK, st);
        Assert.NotEqual(t0, n.RefreshToken);                               // gets a usable new one
        Assert.Equal(HttpStatusCode.OK, (await n.RefreshAsync()).Status);  // and it works
    }

    [Fact]
    public async Task Native_logout_revokes_the_session()
    {
        await _app.SeedUserAsync();
        var n = _app.NewNative();
        await n.LoginAsync();
        var t = n.RefreshToken;
        await n.LogoutAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await n.RefreshAsync(nativeTokenOverride: t)).Status);
    }

    // ───────────────────────── housekeeping ─────────────────────────

    [Fact]
    public async Task Device_limit_signs_out_the_least_recently_used_device()
    {
        await _app.SeedUserAsync();
        var browsers = new List<Browser>();
        for (int i = 0; i < 11; i++)
        {
            var b = _app.NewBrowser();
            await b.LoginAsync();
            browsers.Add(b);
            _app.Time.Advance(TimeSpan.FromMinutes(1));
        }
        Assert.Equal(10, await _app.WithDb(db => db.UserSessions.CountAsync(s => s.RevokedAtUtc == null)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await browsers[0].RefreshAsync()).Status);
        Assert.Equal(HttpStatusCode.OK, (await browsers[10].RefreshAsync()).Status);
    }

    [Fact]
    public async Task Request_logging_redacts_tokens_and_passwords()
    {
        // Redaction is a pure function behind the logging middleware; verify via reflection.
        var t = typeof(Program).Assembly.GetType("ApiLoggingMiddleware")!;
        var m = t.GetMethod("Redact", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        var red = (string)m.Invoke(null, new object?[] { "{\"email\":\"a\",\"password\":\"hunter2\",\"refreshToken\":\"abc.def\",\"token\":\"eyJ\"}" })!;
        Assert.DoesNotContain("hunter2", red);
        Assert.DoesNotContain("abc.def", red);
        Assert.DoesNotContain("eyJ", red);
        Assert.Contains("\"email\":\"a\"", red);
        var q = (string)m.Invoke(null, new object?[] { "?token=eyJabc&x=1" })!;
        Assert.Equal("?token=***&x=1", q);
        await Task.CompletedTask;
    }
}
