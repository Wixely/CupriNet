// Run while the sample's JavaScript module is available. Uses only unreachable loopback UDP.
return await page.EvaluateAsync<string>(@"async () => {
    const m = await import('./_content/CupriNet.Courier.Browser/courier.js');
    let turnRejected = false;
    try { const id = m.create(['turn:example.invalid:3478']); m.close(id); }
    catch { turnRejected = true; }
    if (!turnRejected) throw new Error('TURN configuration was accepted.');
    const a = m.create([]), b = m.create([]);
    try {
        const offer = await m.offer(a);
        const answer = await m.answer(b, offer);
        m.close(b);
        answer.candidates = [{ host: '127.0.0.1', port: 9, priority: 1, kind: 'host' }];
        await m.applyAnswer(a, answer);
        let failed = false;
        try { await m.waitOpen(a); } catch { failed = true; }
        if (!failed) throw new Error('An unreachable direct path succeeded.');
        return 'TURN rejected; unreachable direct path failed without a relay';
    } finally { m.close(a); m.close(b); }
}");
