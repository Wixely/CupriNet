using System.Net;
using CupriNet.Hosting;
using CupriNet.WebRtc;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.WebHost.UseUrls(builder.Configuration["urls"] ?? "http://127.0.0.1:8093");
var app = builder.Build();
var transport = new CupriWebRtcTransport(new IPEndPoint(IPAddress.Loopback, 0));
await using var stun = new StunDiscoveryServer(new IPEndPoint(IPAddress.Loopback, 0));
stun.Start();
await using var node = await CupriNode.CreateAsync(new()
{
    Concordium = "cuprinet.browser-probe",
    EnableOverlayGossip = false,
    CourierWebRtcTransport = transport,
    CourierOptions = new() { RequiredTributeDifficulty = 8 },
}, app.Lifetime.ApplicationStopping);
app.UseBlazorFrameworkFiles();
app.UseStaticFiles();
app.MapGet("/broker", (HttpContext context) =>
{
    context.Response.Headers.CacheControl = "no-store";
    return new
    {
        link = node.IntoneCourierLink(TimeSpan.FromMinutes(30), DateTimeOffset.UtcNow,
        [$"stun:127.0.0.1:{stun.LocalEndPoint.Port}"]).ToUri()
    };
});
app.MapFallbackToFile("index.html");
await app.RunAsync();
