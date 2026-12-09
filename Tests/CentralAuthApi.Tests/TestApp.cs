using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using CentralAuthApi.Data;
using CentralAuthApi.Models;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;

namespace CentralAuthApi.Tests;

public sealed class TestApp : WebApplicationFactory<Program>
{
    public const string Origin = "https://app.example.com";
    public const string Password = "Passw0rd!";
    public FakeTimeProvider Time { get; } = new(DateTimeOffset.UtcNow);
    private readonly string _dbFile = Path.Combine(Path.GetTempPath(), $"auth-tests-{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        // Production => real CORS allow-list, HTTPS-only cookies, HSTS.
        builder.UseEnvironment("Production");
        builder.UseSetting("Cors:AllowedOrigins:0", Origin);
        builder.UseSetting("Session:RotationGraceSeconds", "120");
        builder.UseSetting("Session:SlidingExpirationDays", "30");
        builder.UseSetting("Session:MaxLifetimeDays", "180");

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<DbContextOptions<AuthDbContext>>();
            services.AddDbContext<AuthDbContext>(o => o.UseSqlite($"Data Source={_dbFile};Default Timeout=30"));
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Time);
        });
    }

    public void Init()
    {
        using var scope = Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AuthDbContext>().Database.EnsureCreated();
    }

    public async Task<User> SeedUserAsync(string name = "tester", bool approved = true, string? employeeId = null)
    {
        using var scope = Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var u = new User
        {
            Email = $"{name}@example.com",
            Username = name,
            FullName = name,
            EmployeeId = employeeId,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(Password, 4),
            IsApproved = approved,
            IsPasswordSet = true,
        };
        db.Users.Add(u);
        db.UserAppAccesses.Add(new UserAppAccess { User = u, AppKey = "hiring", IsEnabled = true });
        await db.SaveChangesAsync();
        return u;
    }

    public async Task<T> WithDb<T>(Func<AuthDbContext, Task<T>> f)
    {
        using var scope = Services.CreateScope();
        return await f(scope.ServiceProvider.GetRequiredService<AuthDbContext>());
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        foreach (var f in new[] { _dbFile, _dbFile + "-wal", _dbFile + "-shm" })
            try { File.Delete(f); } catch { }
    }

    public Browser NewBrowser() => new(this);
    public Browser NewNative() => new(this, native: true);
}

/// <summary>
/// A hand-rolled cookie jar + client so tests control exactly which refresh
/// token is sent (needed to replay old tokens and simulate lost responses).
/// </summary>
public sealed class Browser
{
    public const string CookieName = "oneapp_rt";
    private readonly HttpClient _http;
    private readonly bool _native;

    public string? RefreshCookie { get; set; }
    public string? RefreshToken { get; set; }   // native only
    public string? AccessToken { get; set; }
    public string DeviceId { get; set; } = Guid.NewGuid().ToString("N");
    public List<string> LastSetCookies { get; private set; } = new();
    public string? Origin { get; set; } = TestApp.Origin;
    public bool SendCsrfHeader { get; set; } = true;

    public Browser(TestApp app, bool native = false)
    {
        _native = native;
        _http = app.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = false,
            AllowAutoRedirect = false,
        });
    }

    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body = null,
        bool withBearer = false, string? cookieOverride = null)
    {
        var req = new HttpRequestMessage(method, path);
        if (body != null) req.Content = JsonContent.Create(body);
        req.Headers.Add("X-Device-Id", DeviceId);
        if (_native) req.Headers.Add("X-Client-Type", "native");
        else
        {
            if (Origin != null) req.Headers.Add("Origin", Origin);
            if (SendCsrfHeader) req.Headers.Add("X-CSRF-Guard", "1");
            var cookie = cookieOverride ?? RefreshCookie;
            // Same rules a browser applies: Path=/auth only.
            if (cookie != null && path.StartsWith("/auth"))
                req.Headers.Add("Cookie", $"{CookieName}={cookie}");
        }
        if (withBearer && AccessToken != null)
            req.Headers.Authorization = new("Bearer", AccessToken);

        var res = await _http.SendAsync(req);
        LastSetCookies = res.Headers.TryGetValues("Set-Cookie", out var v) ? v.ToList() : new();
        if (!_native)
        {
            foreach (var sc in LastSetCookies.Where(c => c.StartsWith(CookieName + "=")))
            {
                var val = sc[(CookieName.Length + 1)..].Split(';')[0];
                RefreshCookie = string.IsNullOrEmpty(val) ? null : val;   // deletion => empty value
            }
        }
        return res;
    }

    public async Task<JsonElement> LoginAsync(string id = "tester", string password = TestApp.Password, bool? rememberMe = null)
    {
        var res = await SendAsync(HttpMethod.Post, "/auth/login",
            rememberMe == null
                ? new { email = id, password }
                : new { email = id, password, rememberMe });
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        AccessToken = json.GetProperty("token").GetString();
        if (_native) RefreshToken = json.GetProperty("refreshToken").GetString();
        return json;
    }

    public async Task<(HttpStatusCode Status, JsonElement Body)> RefreshAsync(string? cookieOverride = null, string? nativeTokenOverride = null)
    {
        var res = await SendAsync(HttpMethod.Post, "/auth/refresh",
            _native ? new { refreshToken = nativeTokenOverride ?? RefreshToken } : null,
            cookieOverride: cookieOverride);
        var text = await res.Content.ReadAsStringAsync();
        var body = string.IsNullOrWhiteSpace(text) ? default : JsonDocument.Parse(text).RootElement.Clone();
        if (res.IsSuccessStatusCode)
        {
            AccessToken = body.GetProperty("token").GetString();
            if (_native && body.TryGetProperty("refreshToken", out var rt)) RefreshToken = rt.GetString();
        }
        return (res.StatusCode, body);
    }

    public async Task<HttpResponseMessage> LogoutAsync() =>
        await SendAsync(HttpMethod.Post, "/auth/logout", _native ? new { refreshToken = RefreshToken } : null);
}
