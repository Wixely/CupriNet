# Browser peers sample

Two browser contexts exchange private invitations, authenticate with CupriNet and send signed, encrypted
Conduit messages over a direct WebRTC DataChannel. The local host supplies static files, a Courier broker
and STUN discovery. It never forwards messages between the peers.

From the repository root in Windows PowerShell:

```powershell
dotnet restore samples/BrowserPeers.Host/BrowserPeers.Host.csproj
$env:ASPNETCORE_ENVIRONMENT = 'Development'
dotnet run --project samples/BrowserPeers.Host -c Release --no-restore
```

Open `http://127.0.0.1:8093` in two independent browser contexts. Approve the coordinator and discovery
service, create an invitation in one, paste it into the other, inspect it and connect. Once connected,
stop the host and confirm that messages still arrive in both directions. Disconnect clears the session.
The repository's VS Code launch configuration builds and starts this host too.
Reproducible MCPHub Playwright C# scripts are in `tests/browser/ConnectPeers.csx` and
`tests/browser/AfterBrokerStops.csx`. Pass their contents to `browser_run_code` in one dedicated instance;
the second script requires stopping the sample host first. They keep invitations inside the browser test.
`tests/browser/DirectFailure.csx` checks TURN rejection and failure of an unreachable direct UDP path.

The sample uses the isolated `cuprinet.browser-probe` network, loopback-only UDP listeners and reduced
proof-of-work for local testing. Its invitations contain a channel secret: share them privately and never
put them in logs, server URL queries or screenshots. Only the approved coordinator fingerprint and
discovery list persist in local storage. A changed key requires fresh approval.

The browser app uses Blazor WebAssembly's managed runtime with `WasmBuildNative=false`. This avoids
the native WebAssembly toolchain's Python/Node dependencies, as requested. AOT and performance testing
remain future work. Browser-native WebRTC is accessed through a small, repository-owned JavaScript module;
there are no CDN assets or JavaScript package-manager steps.

To publish the host and its static assets:

```powershell
dotnet publish samples/BrowserPeers.Host -c Release -o artifacts/browser-peers
dotnet artifacts/browser-peers/BrowserPeers.Host.dll
```

This loopback sample is not a public deployment. A public application needs HTTPS, reachable UDP endpoints,
an explicit discovery policy and its own invitation UI. See [Lodestar configuration](../../node/CupriNet.Lodestar/README.md)
for the deployable coordinator. The core client takes a transport factory, so other clients can use
the same protocol without depending on Blazor or ASP.NET Core.
