using CentralAuthApi.Data;
using CentralAuthApi.Emails;
using CentralAuthApi.Middleware;
using CentralAuthApi.Models;
using CentralAuthApi.Service;
using CentralAuthApi.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using System.IdentityModel.Tokens.Jwt;
using System.IO.Compression;
using System.Text;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// -------------------- LOCAL TEST ACCOUNT (Development only) --------------------
// Config is kept apart from production settings; the password comes from .NET User Secrets.
if (builder.Environment.IsDevelopment())
{
    // Slot the file in right after the other appsettings*.json so User Secrets, environment
    // variables and the command line can still override it.
    var json = new Microsoft.Extensions.Configuration.Json.JsonConfigurationSource
    { Path = "appsettings.LocalTest.json", Optional = true, ReloadOnChange = true };
    json.ResolveFileProvider();
    var idx = builder.Configuration.Sources.ToList()
        .FindLastIndex(x => x is Microsoft.Extensions.Configuration.Json.JsonConfigurationSource) + 1;
    ((IConfigurationBuilder)builder.Configuration).Sources.Insert(idx, json);
}
builder.Services.Configure<LocalTestAuthSettings>(builder.Configuration.GetSection("LocalTestAuth"));
builder.Services.AddSingleton<LocalTestAuthService>();

// -------------------- DATABASE --------------------


builder.Services.AddDbContext<AuthDbContext>(options =>
{
    options.UseSqlServer(
        builder.Configuration.GetConnectionString("Dbconn"),
        sql => sql.EnableRetryOnFailure()
    );
});

// -------------------- RATE LIMITING --------------------


builder.Services.AddRateLimiter(options =>
{
    // ✅ Global — all endpoints
    options.AddFixedWindowLimiter("global", o =>
    {
        o.PermitLimit = 100;
        o.Window = TimeSpan.FromMinutes(1);
        o.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
        o.QueueLimit = 0;
    });

    // ✅ Auth — login, register, forgot password
    options.AddFixedWindowLimiter("auth", o =>
    {
        o.PermitLimit = 5;
        o.Window = TimeSpan.FromMinutes(1);
        o.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
        o.QueueLimit = 0;
    });

    // ✅ Refresh — per client IP, generous: every tab/device refreshes on its own
    options.AddPolicy("refresh", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 60,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));

    // ✅ Custom 429 response
    options.OnRejected = async (context, token) =>
    {
        var retryAfter = 60;
        if (context.Lease.TryGetMetadata(
            MetadataName.RetryAfter, out var retryAfterTs))
            retryAfter = (int)retryAfterTs.TotalSeconds;

        context.HttpContext.Response.StatusCode = 429;
        context.HttpContext.Response.ContentType = "application/json";

        await context.HttpContext.Response.WriteAsJsonAsync(new
        {
            success = false,
            statusCode = 429,
            message = $"Too many requests. Please wait {retryAfter} seconds.",
            data = (object?)null,
            retryAfter
        }, token);
    };
});

// -------------------- CONTROLLERS --------------------
builder.Services.AddControllers()
    .AddJsonOptions(o =>
        o.JsonSerializerOptions.PropertyNameCaseInsensitive = true);

// -------------------- JWT SETTINGS --------------------
builder.Services.Configure<JwtSettings>(builder.Configuration.GetSection("Jwt"));

var jwtSettings = builder.Configuration.GetSection("Jwt").Get<JwtSettings>()!;
var keyBytes = Encoding.UTF8.GetBytes(jwtSettings.Key);

// -------------------- APPLICATION SERVICES --------------------


builder.Services.AddScoped<UserService>();
builder.Services.AddScoped<JwtTokenService>();

// -------------------- PERSISTENT LOGIN (refresh-token sessions) --------------------
builder.Services.Configure<SessionSettings>(builder.Configuration.GetSection("Session"));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddScoped<SessionService>();
builder.Services.AddScoped<RefreshCookieService>();

builder.Services.Configure<EmailSettings>(
    builder.Configuration.GetSection("AppSettings:EmailSettings"));


builder.Services.AddScoped<IEmailService, SmtpEmailService>();

// -------------------- AUTHENTICATION --------------------
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,

            ValidIssuer = jwtSettings.Issuer,
            ValidAudience = jwtSettings.Audience,
            IssuerSigningKey = new SymmetricSecurityKey(keyBytes),

            RoleClaimType = "is_admin",
            NameClaimType = JwtRegisteredClaimNames.Sub,
            ClockSkew = TimeSpan.Zero
        };

        // ✅ Only allow HTTP in Development
        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
        options.SaveToken = true;
    });



builder.Services.Configure<FormOptions>(o =>
{
    o.MultipartBodyLengthLimit = 25 * 1024 * 1024; // 25 MB
});

builder.WebHost.ConfigureKestrel(o =>
{
    o.Limits.MaxRequestBodySize = 25 * 1024 * 1024;
});

// -------------------- RESPONSE COMPRESSION --------------------
builder.Services.AddResponseCompression(options =>
{
    options.EnableForHttps = true;
    options.Providers.Add<BrotliCompressionProvider>();
    options.Providers.Add<GzipCompressionProvider>();
});

builder.Services.Configure<BrotliCompressionProviderOptions>(options =>
{
    options.Level = CompressionLevel.Fastest;
});

builder.Services.Configure<GzipCompressionProviderOptions>(options =>
{
    options.Level = CompressionLevel.Fastest;
});

builder.Services.AddScoped<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, CentralAuthApi.Authorization.AdminHandler>();
builder.Services.AddAuthorization(o =>
    o.AddPolicy(CentralAuthApi.Authorization.Policies.AdminOnly,
        p => p.RequireAuthenticatedUser().AddRequirements(new CentralAuthApi.Authorization.AdminRequirement())));
builder.Services.AddMemoryCache();

// -------------------- SWAGGER — Dev only --------------------
var swaggerEnabled = builder.Configuration.GetValue<bool>("Swagger:Enabled");

builder.Services.AddEndpointsApiExplorer();

if (swaggerEnabled)
{
    builder.Services.AddSwaggerGen(c =>
    {
        c.SwaggerDoc("v1", new OpenApiInfo
        {
            Title = "CentralAuth API",
            Version = "v1",
            Description = "Central authentication API — manages users, JWT tokens, and email verification.",
            Contact = new OpenApiContact
            {
                Name = "Aries Solutions Dev Team",
                Email = "support@ariesesolutions.com"
            }
        });

        c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
        {
            Name = "Authorization",
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
            In = ParameterLocation.Header,
            Description = "Enter JWT token like: Bearer {token}"
        });

        c.AddSecurityRequirement(new OpenApiSecurityRequirement
        {
                {
                    new OpenApiSecurityScheme
                    {
                        Reference = new OpenApiReference
                        {
                            Type = ReferenceType.SecurityScheme,
                            Id   = "Bearer"
                        }
                    },
                    Array.Empty<string>()
                }
        });
    });
}

// -------------------- CORS --------------------


// The refresh token travels in an HttpOnly cookie, so the browser only sends it
// on cross-origin requests when the API answers with Access-Control-Allow-
// Credentials: true AND a concrete (non-wildcard) Access-Control-Allow-Origin.
// Production origins come from Cors:AllowedOrigins.
var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>()
                     ?? Array.Empty<string>();

builder.Services.AddCors(options =>
{
    // Development only: reflect any origin (credentials forbid the "*" wildcard).
    options.AddPolicy("AllowAll", policy =>
        policy.SetIsOriginAllowed(_ => true)
              .AllowCredentials()
              .AllowAnyMethod()
              .AllowAnyHeader());

    options.AddPolicy("ProdCors", policy =>
        policy.WithOrigins(allowedOrigins)
              .AllowCredentials()
              .AllowAnyHeader()
              .AllowAnyMethod());
});


// -------------------- APP PIPELINE --------------------
var app = builder.Build();

app.UseMiddleware<GlobalExceptionMiddleware>();     // 1st — catches ALL exceptions
app.UseMiddleware<PerformanceMonitorMiddleware>();  // 2nd — measures time
app.UseMiddleware<ApiLoggingMiddleware>();          // 3rd — logs requests
                                                    // 4th — validates JWT
app.UseRateLimiter();
app.UseResponseCompression();

// ✅ Swagger only in Development
if (swaggerEnabled)
{
    app.UseSwagger();
    app.UseSwaggerUI(c =>
    {
        c.SwaggerEndpoint("/swagger/v1/swagger.json", "CentralAuth API v1");
        c.RoutePrefix = "swagger";
        c.DocumentTitle = "CentralAuth API Documentation";
        c.DefaultModelsExpandDepth(-1);
        c.DisplayRequestDuration();
        c.EnableFilter();
        c.EnableDeepLinking();
        c.EnablePersistAuthorization();
    });

    // ✅ Root redirects to Swagger in Dev only
    app.MapGet("/", ctx =>
    {
        ctx.Response.Redirect("/swagger/index.html");
        return Task.CompletedTask;
    });
}
else
{
    // ✅ Root returns 403 in Production — no info leakage
    app.MapGet("/", () => Results.Forbid());
}

// ✅ Health check — always available in both environments
app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    app = "CentralAuth API",
    env = app.Environment.EnvironmentName,
    time = DateTime.UtcNow
}));

// ✅ HTTPS only in Production (+ HSTS so browsers never downgrade the cookie)
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.UseRouting();

app.UseCors(app.Environment.IsDevelopment() ? "AllowAll" : "ProdCors");

app.UseAuthentication();
app.UseMiddleware<CentralAuthApi.Middleware.LocalTestIsolationMiddleware>();
app.UseAuthorization();

app.MapControllers();

app.Run();

// Lets integration tests host the app (WebApplicationFactory<Program>).
public partial class Program { }