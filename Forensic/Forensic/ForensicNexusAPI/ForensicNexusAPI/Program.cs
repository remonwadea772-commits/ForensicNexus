using System.Text;
using ForensicNexusAPI.Data;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

// ------------------- Controllers + Swagger -------------------
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// ------------------- CORS (Frontend: localhost:3000) -------------------
builder.Services.AddCors(options =>
{
    options.AddPolicy("DesktopPolicy", policy =>
    {
        policy
            // Electron بيبعت Origin: null
            .SetIsOriginAllowed(origin =>
                string.IsNullOrEmpty(origin) ||
                origin == "null" ||
                origin.StartsWith("http://localhost") ||
                origin.StartsWith("http://127.0.0.1")
            )
            .AllowAnyHeader()
            .AllowAnyMethod()
            .AllowCredentials();
    });
});
// ------------------- DbContext (SQL Server) -------------------
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

builder.Services.AddDbContext<ChatDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

// ------------------- HttpClient for Ollama -------------------
builder.Services.AddHttpClient("Ollama", client =>
{
    client.BaseAddress = new Uri("http://localhost:11434");
});

// ------------------- HttpClient for read-only Python DFIR Agent -------------------
builder.Services.AddHttpClient("DfirAgent", client =>
{
    client.BaseAddress = new Uri("http://127.0.0.1:8000");
    client.Timeout = TimeSpan.FromMinutes(30);
});

// ------------------- JWT Auth -------------------
var jwtKey = builder.Configuration["Jwt:Key"];
if (string.IsNullOrWhiteSpace(jwtKey))
{
    throw new Exception("Jwt:Key is missing in appsettings.json");
}

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

// ------------------- Middleware -------------------
app.UseSwagger();
app.UseSwaggerUI();

app.UseCors("DesktopPolicy");
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();
