// Stop the owned sample host after ConnectPeers.csx, then run this in the same instance.
var stopped = false;
try { await page.Context.APIRequest.GetAsync("http://127.0.0.1:8093/broker", new() { Timeout = 2000 }); }
catch (Microsoft.Playwright.PlaywrightException) { stopped = true; }
if (!stopped) throw new Exception("Stop the coordinator before running this check.");
var guest = page.Context.Browser.Contexts.Last().Pages[0];
await page.GetByTestId("message").FillAsync("host after coordinator stopped");
await page.GetByTestId("send").ClickAsync();
await guest.GetByTestId("messages").GetByText("Peer: host after coordinator stopped", new() { Exact = true }).WaitForAsync();
await guest.GetByTestId("message").FillAsync("guest after coordinator stopped");
await guest.GetByTestId("send").ClickAsync();
await page.GetByTestId("messages").GetByText("Peer: guest after coordinator stopped", new() { Exact = true }).WaitForAsync();
return new { coordinatorStopped = true, bidirectional = true };
