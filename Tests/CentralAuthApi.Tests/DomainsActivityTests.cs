using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using CentralAuthApi.Data;
using CentralAuthApi.Models;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CentralAuthApi.Tests;

public class DomainsActivityTests : IDisposable
{
    private readonly TestApp _app = new();
    public DomainsActivityTests() { _app.Init(); }
    public void Dispose() => _app.Dispose();

    private async Task<Browser> SignedIn(string name, bool admin = false, params string[] apps)
    {
        var u = await _app.SeedUserAsync(name);
        await _app.WithDb(async db =>
        {
            var x = await db.Users.FirstAsync(v => v.Id == u.Id);
            x.IsAdmin = admin;
            foreach (var a in apps) db.UserAppAccesses.Add(new UserAppAccess { UserId = x.Id, AppKey = a, IsEnabled = true });
            await db.SaveChangesAsync(); return 0;
        });
        var b = _app.NewBrowser();
        await b.LoginAsync(name);
        return b;
    }

    private static object Dom(string name = "CRM", string url = "https://crm.example.com", string status = "Active", string? exp = null) =>
        new { softwareName = name, domainUrl = url, status, expiryDate = exp };

    // ───────────────────────── authorization ─────────────────────────

    [Fact]
    public async Task Anonymous_callers_get_401_everywhere()
    {
        var b = _app.NewBrowser();
        foreach (var (m, p) in new[] { (HttpMethod.Get, "/software-domains"), (HttpMethod.Post, "/software-domains"),
            (HttpMethod.Get, "/user-activity/summary"), (HttpMethod.Get, "/user-activity/modules"),
            (HttpMethod.Get, "/user-activity/users"), (HttpMethod.Post, "/user-activity/event") })
            Assert.Equal(HttpStatusCode.Unauthorized, (await b.SendAsync(m, p, m == HttpMethod.Post ? new { } : null)).StatusCode);
    }

    [Fact]
    public async Task Regular_users_get_403_on_every_admin_endpoint()
    {
        var u = await SignedIn("regular");
        foreach (var (m, p) in new[] { (HttpMethod.Get, "/software-domains"), (HttpMethod.Post, "/software-domains"),
            (HttpMethod.Put, "/software-domains/1"), (HttpMethod.Delete, "/software-domains/1"),
            (HttpMethod.Get, "/user-activity/summary"), (HttpMethod.Get, "/user-activity/modules"), (HttpMethod.Get, "/user-activity/users") })
            Assert.Equal(HttpStatusCode.Forbidden, (await u.SendAsync(m, p, m == HttpMethod.Get || m == HttpMethod.Delete ? null : Dom(), withBearer: true)).StatusCode);
    }

    [Fact]
    public async Task A_token_that_says_admin_stops_working_the_moment_the_user_is_demoted()
    {
        var a = await SignedIn("boss", admin: true);
        Assert.Equal(HttpStatusCode.OK, (await a.SendAsync(HttpMethod.Get, "/software-domains", withBearer: true)).StatusCode);
        await _app.WithDb(async db => { (await db.Users.FirstAsync(x => x.Username == "boss")).IsAdmin = false; await db.SaveChangesAsync(); return 0; });
        Assert.Equal(HttpStatusCode.Forbidden, (await a.SendAsync(HttpMethod.Get, "/software-domains", withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await a.SendAsync(HttpMethod.Get, "/user-activity/summary", withBearer: true)).StatusCode);
    }

    // ───────────────────────── software domains ─────────────────────────

    [Fact]
    public async Task Domains_crud_validation_and_derived_status()
    {
        var a = await SignedIn("boss", admin: true);
        var today = DateTime.UtcNow.Date;

        var created = await a.SendAsync(HttpMethod.Post, "/software-domains", Dom("CRM", "Crm.Example.com", exp: today.AddDays(200).ToString("yyyy-MM-dd")), withBearer: true);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var c = await created.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("https://crm.example.com/", c.GetProperty("domainUrl").GetString());   // scheme added, host lower-cased
        Assert.Equal("Active", c.GetProperty("status").GetString());
        var id = c.GetProperty("id").GetInt32();

        // derived statuses
        async Task<string> StatusOf(string name, string url, string status, DateTime? exp)
        {
            var r = await a.SendAsync(HttpMethod.Post, "/software-domains", Dom(name, url, status, exp?.ToString("yyyy-MM-dd")), withBearer: true);
            return (await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString()!;
        }
        Assert.Equal("Expired", await StatusOf("Old", "https://old.example.com", "Active", today.AddDays(-1)));
        Assert.Equal("Expiring Soon", await StatusOf("Soon", "https://soon.example.com", "Active", today.AddDays(30)));
        Assert.Equal("Active", await StatusOf("Later", "https://later.example.com", "Active", today.AddDays(31)));
        Assert.Equal("Active", await StatusOf("NoExp", "https://noexp.example.com", "Active", null));
        Assert.Equal("Inactive", await StatusOf("Off", "https://off.example.com", "Inactive", today.AddDays(5)));   // inactive wins

        // validation
        foreach (var bad in new object[] {
            Dom("", "https://a.example.com"), Dom("X", ""), Dom("X", "not a url"), Dom("X", "ftp://files.example.com"),
            Dom("X", "https://nodot"), Dom("X", "https://user:pw@example.com"), Dom("X", "https://ok.example.com", "Maybe"),
            Dom(new string('n', 151), "https://long.example.com") })
            Assert.Equal(HttpStatusCode.BadRequest, (await a.SendAsync(HttpMethod.Post, "/software-domains", bad, withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await a.SendAsync(HttpMethod.Post, "/software-domains", Dom("Dup", "https://CRM.example.com/"), withBearer: true)).StatusCode);

        // update
        var upd = await a.SendAsync(HttpMethod.Put, $"/software-domains/{id}", Dom("CRM 2", "https://crm2.example.com", "Inactive"), withBearer: true);
        Assert.Equal(HttpStatusCode.OK, upd.StatusCode);
        Assert.Equal("Inactive", (await upd.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await a.SendAsync(HttpMethod.Put, "/software-domains/99999", Dom(), withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await a.SendAsync(HttpMethod.Put, $"/software-domains/{id}", Dom("CRM 2", "https://old.example.com"), withBearer: true)).StatusCode);

        // list + delete
        var list = await (await a.SendAsync(HttpMethod.Get, "/software-domains", withBearer: true)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(6, list.GetArrayLength());
        Assert.Equal(HttpStatusCode.NoContent, (await a.SendAsync(HttpMethod.Delete, $"/software-domains/{id}", withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await a.SendAsync(HttpMethod.Delete, $"/software-domains/{id}", withBearer: true)).StatusCode);
    }

    // ───────────────────────── activity recording ─────────────────────────

    private Task<int> Count(string kind, int? userId = null) => _app.WithDb(db =>
        db.UserActivityEvents.CountAsync(e => e.Kind == kind && (userId == null || e.UserId == userId)));

    [Fact]
    public async Task A_successful_login_is_recorded_and_a_failed_one_is_not()
    {
        await _app.SeedUserAsync("alice");
        var b = _app.NewBrowser();
        var bad = await b.SendAsync(HttpMethod.Post, "/auth/login", new { email = "alice", password = "wrong" });
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        Assert.Equal(0, await Count("login"));
        await b.LoginAsync("alice");
        Assert.Equal(1, await Count("login"));
        await b.RefreshAsync();                       // a token refresh is not a login
        Assert.Equal(1, await Count("login"));
    }

    [Fact]
    public async Task Foreground_and_visit_events_are_validated_and_capped()
    {
        var u = await SignedIn("carol");
        Assert.Equal(HttpStatusCode.NoContent, (await u.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "foreground", module = "dashboard", seconds = 30 }, withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await u.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "visit", module = "bugreports" }, withBearer: true)).StatusCode);
        foreach (var bad in new object[] {
            new { kind = "foreground", module = "dashboard", seconds = 0 }, new { kind = "foreground", module = "dashboard", seconds = 66 },
            new { kind = "foreground", module = "dashboard", seconds = -5 }, new { kind = "login", module = "dashboard", seconds = 5 },
            new { kind = "launch", module = "hiring", seconds = 0 },                 // clients cannot forge launches
            new { kind = "foreground", module = "nonsense", seconds = 10 } })
            Assert.Equal(HttpStatusCode.BadRequest, (await u.SendAsync(HttpMethod.Post, "/user-activity/event", bad, withBearer: true)).StatusCode);

        // cannot report more foreground time than the wall clock allows (≈10 min window)
        var codes = new List<HttpStatusCode>();
        for (var i = 0; i < 14; i++)
            codes.Add((await u.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "foreground", module = "dashboard", seconds = 60 }, withBearer: true)).StatusCode);
        Assert.Contains(HttpStatusCode.TooManyRequests, codes);
        var secs = await _app.WithDb(db => db.UserActivityEvents.Where(e => e.Kind == "foreground").SumAsync(e => e.Seconds));
        Assert.InRange(secs, 1, 10 * 60 + 65);
    }

    [Fact]
    public async Task Launch_is_recorded_only_when_the_server_authorises_it()
    {
        var u = await SignedIn("dave", false, "hiring");
        Assert.Equal(HttpStatusCode.NoContent, (await u.SendAsync(HttpMethod.Post, "/user-activity/launch", new { appKey = "hiring" }, withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await u.SendAsync(HttpMethod.Post, "/user-activity/launch", new { appKey = "travel" }, withBearer: true)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await u.SendAsync(HttpMethod.Post, "/user-activity/launch", new { appKey = "bogus" }, withBearer: true)).StatusCode);
        Assert.Equal(1, await Count("launch"));
    }

    // ───────────────────────── reporting accuracy ─────────────────────────

    [Fact]
    public async Task Summary_is_accurate_filterable_and_lists_users_without_activity()
    {
        var admin = await SignedIn("boss", admin: true);
        var e1 = await SignedIn("emp1", false, "hiring");
        var e2 = await SignedIn("emp2");
        await _app.SeedUserAsync("idle");        // never signs in

        await e1.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "foreground", module = "dashboard", seconds = 60 }, withBearer: true);
        await e1.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "foreground", module = "dashboard", seconds = 30 }, withBearer: true);
        await e1.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "foreground", module = "bugreports", seconds = 20 }, withBearer: true);
        await e1.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "visit", module = "bugreports" }, withBearer: true);
        await e1.SendAsync(HttpMethod.Post, "/user-activity/launch", new { appKey = "hiring" }, withBearer: true);
        await e2.SendAsync(HttpMethod.Post, "/user-activity/event", new { kind = "visit", module = "developerdocs" }, withBearer: true);

        var from = Uri.EscapeDataString(DateTime.UtcNow.AddDays(-1).ToString("o"));
        var to = Uri.EscapeDataString(DateTime.UtcNow.AddDays(1).ToString("o"));
        async Task<JsonElement> Get(string q) => await (await admin.SendAsync(HttpMethod.Get, $"/user-activity/summary?from={from}&to={to}{q}", withBearer: true)).Content.ReadFromJsonAsync<JsonElement>();

        var all = await Get("");
        var c = all.GetProperty("cards");
        Assert.Equal(4, c.GetProperty("matchingUsers").GetInt32());          // boss, emp1, emp2, idle
        Assert.Equal(3, c.GetProperty("successfulLogins").GetInt32());       // boss, emp1, emp2
        Assert.Equal(110, c.GetProperty("recordedActiveSeconds").GetInt32());
        Assert.Equal(2, c.GetProperty("moduleVisits").GetInt32());
        Assert.Equal(1, c.GetProperty("launchAuthorizations").GetInt32());
        Assert.NotEqual(JsonValueKind.Null, all.GetProperty("trackingStartedUtc").ValueKind);

        var rows = all.GetProperty("users").EnumerateArray().ToDictionary(r => r.GetProperty("name").GetString()!);
        Assert.Equal(110, rows["emp1"].GetProperty("recordedSeconds").GetInt32());
        Assert.Equal("dashboard", rows["emp1"].GetProperty("mostUsedModule").GetString());
        Assert.Equal("Tracked", rows["emp1"].GetProperty("coverage").GetString());
        Assert.Equal("Partial", rows["emp2"].GetProperty("coverage").GetString());       // login + visit only
        Assert.Equal("No activity", rows["idle"].GetProperty("coverage").GetString());
        Assert.Equal(JsonValueKind.Null, rows["idle"].GetProperty("lastActivityUtc").ValueKind);

        // filters
        var one = await Get($"&userId={rows["emp1"].GetProperty("userId").GetInt32()}");
        Assert.Equal(1, one.GetProperty("cards").GetProperty("matchingUsers").GetInt32());
        Assert.Equal(110, one.GetProperty("cards").GetProperty("recordedActiveSeconds").GetInt32());
        var s = await Get("&search=emp2");
        Assert.Equal(1, s.GetProperty("cards").GetProperty("matchingUsers").GetInt32());
        Assert.Equal(0, s.GetProperty("cards").GetProperty("recordedActiveSeconds").GetInt32());

        // a range entirely in the past sees nothing
        var pf = Uri.EscapeDataString(DateTime.UtcNow.AddDays(-30).ToString("o")); var pt = Uri.EscapeDataString(DateTime.UtcNow.AddDays(-20).ToString("o"));
        var past = await (await admin.SendAsync(HttpMethod.Get, $"/user-activity/summary?from={pf}&to={pt}", withBearer: true)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, past.GetProperty("cards").GetProperty("successfulLogins").GetInt32());

        // bad ranges
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(HttpMethod.Get, $"/user-activity/summary?from={to}&to={from}", withBearer: true)).StatusCode);
        var longFrom = Uri.EscapeDataString(DateTime.UtcNow.AddDays(-500).ToString("o"));
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(HttpMethod.Get, $"/user-activity/summary?from={longFrom}&to={to}", withBearer: true)).StatusCode);

        // module analytics
        var mods = await (await admin.SendAsync(HttpMethod.Get, $"/user-activity/modules?from={from}&to={to}", withBearer: true)).Content.ReadFromJsonAsync<JsonElement>();
        var m = mods.GetProperty("modules").EnumerateArray().ToDictionary(r => r.GetProperty("module").GetString()!);
        Assert.Equal(90, m["dashboard"].GetProperty("recordedSeconds").GetInt32());
        Assert.Equal(1, m["bugreports"].GetProperty("visits").GetInt32());
        Assert.Equal(20, m["bugreports"].GetProperty("recordedSeconds").GetInt32());
        Assert.Equal(1, m["hiring"].GetProperty("launchAuthorizations").GetInt32());
        Assert.Equal(1, m["developerdocs"].GetProperty("uniqueUsers").GetInt32());
    }
}
