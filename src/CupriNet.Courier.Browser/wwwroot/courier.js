const connections = new Map();
let serial = 0;
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
function connection(id) {
    const c = connections.get(id);
    if (!c) throw new Error('The peer connection is closed.');
    return c;
}
function install(c, dc) {
    if (c.dc) { dc.close(); throw new Error('Only one DataChannel is allowed.'); }
    if (!dc.ordered || dc.maxRetransmits !== null || dc.maxPacketLifeTime !== null) {
        dc.close(); throw new Error('CupriNet requires reliable ordered delivery.');
    }
    c.dc = dc;
    dc.binaryType = 'arraybuffer';
    dc.onmessage = event => {
        if (!(event.data instanceof ArrayBuffer) || event.data.byteLength > 262144) { close(c.id); return; }
        const bytes = new Uint8Array(event.data);
        if (c.dotnet) c.dotnet.invokeMethodAsync('Message', bytes).catch(() => close(c.id));
        else if (c.queue.length < 128) c.queue.push(bytes);
        else close(c.id);
    };
    dc.onclose = () => c.dotnet?.invokeMethodAsync('Closed').catch(() => {});
    dc.onerror = () => close(c.id);
}
export function create(stunServers) {
    if (stunServers.length > 4 || stunServers.some(s => !/^stun:[a-z0-9.:[\]-]+$/i.test(s)))
        throw new Error('Only explicitly configured STUN servers are supported.');
    const pc = new RTCPeerConnection({ iceServers: stunServers.map(urls => ({ urls })), bundlePolicy: 'max-bundle' });
    const c = { id: ++serial, pc, dc: null, queue: [], dotnet: null };
    connections.set(c.id, c);
    pc.ondatachannel = event => { try { install(c, event.channel); } catch { close(c.id); } };
    pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed' || pc.connectionState === 'closed') close(c.id);
    };
    return c.id;
}
function fingerprint(sdp) {
    const found = sdp.match(/^a=fingerprint:sha-256 ([0-9A-F:]+)\r?$/im);
    if (!found) throw new Error('The peer must use a SHA-256 DTLS fingerprint.');
    return Uint8Array.from(found[1].split(':'), p => parseInt(p, 16));
}
function describe(sdp) {
    const value = prefix => sdp.split(/\r?\n/).find(line => line.startsWith(prefix))?.slice(prefix.length);
    const candidates = [];
    for (const line of sdp.split(/\r?\n/)) {
        if (!line.startsWith('a=candidate:')) continue;
        const p = line.slice(12).split(/\s+/);
        if (p[1] !== '1' || p[2].toLowerCase() !== 'udp') continue;
        if (!['host', 'srflx', 'prflx'].includes(p[7])) throw new Error('Relayed candidates are forbidden.');
        candidates.push({ host: p[4], port: Number(p[5]), priority: Number(p[3]), kind: p[7] });
    }
    if (!candidates.length || candidates.length > 16) throw new Error('No bounded direct ICE candidate set was gathered.');
    return { iceUfrag: value('a=ice-ufrag:'), icePassword: value('a=ice-pwd:'), fingerprint: fingerprint(sdp),
        maxMessageBytes: Number(value('a=max-message-size:') || 65536), candidates };
}
function sdp(d, type, iceLite = false) {
    const fp = [...d.fingerprint].map(b => b.toString(16).padStart(2, '0')).join(':');
    const candidates = d.candidates.map((c, i) => {
        if (!['host', 'srflx', 'prflx'].includes(c.kind)) throw new Error('Relayed candidates are forbidden.');
        return `a=candidate:${i + 1} 1 udp ${c.priority} ${c.host} ${c.port} typ ${c.kind}`;
    });
    return ['v=0', 'o=- 0 0 IN IP4 0.0.0.0', 's=-', 't=0 0', 'a=group:BUNDLE 0',
        'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0', 'a=mid:0',
        'a=sctp-port:5000', `a=max-message-size:${d.maxMessageBytes}`, `a=ice-ufrag:${d.iceUfrag}`,
        `a=ice-pwd:${d.icePassword}`, `a=fingerprint:sha-256 ${fp}`,
        `a=setup:${iceLite ? 'passive' : type === 'offer' ? 'actpass' : 'active'}`,
        ...(iceLite ? ['a=ice-lite'] : []), ...candidates, 'a=end-of-candidates', ''].join('\r\n');
}
async function gathered(c) {
    const end = performance.now() + 12000;
    while (c.pc.iceGatheringState !== 'complete') {
        if (c.pc.connectionState === 'closed' || performance.now() > end) throw new Error('ICE gathering timed out.');
        await delay(20);
    }
    return describe(c.pc.localDescription.sdp);
}
export async function offer(id) {
    const c = connection(id);
    install(c, c.pc.createDataChannel('cuprinet', { ordered: true }));
    await c.pc.setLocalDescription(await c.pc.createOffer());
    return gathered(c);
}
export async function answer(id, description) {
    const c = connection(id);
    await c.pc.setRemoteDescription({ type: 'offer', sdp: sdp(description, 'offer') });
    await c.pc.setLocalDescription(await c.pc.createAnswer());
    return gathered(c);
}
export async function applyAnswer(id, description) {
    await connection(id).pc.setRemoteDescription({ type: 'answer', sdp: sdp(description, 'answer') });
}
export async function dialStatic(id, p) {
    const c = connection(id);
    install(c, c.pc.createDataChannel('cuprinet', { ordered: true }));
    await c.pc.setLocalDescription(await c.pc.createOffer());
    const fp = Uint8Array.from(p.fingerprint.match(/../g), b => parseInt(b, 16));
    const d = { iceUfrag: p.ufrag, icePassword: p.password, fingerprint: fp, maxMessageBytes: 262144,
        candidates: [{ host: p.host, port: p.port, priority: 2130706431, kind: 'host' }] };
    await c.pc.setRemoteDescription({ type: 'answer', sdp: sdp(d, 'answer', true) });
}
async function direct(c) {
    const stats = await c.pc.getStats();
    let pair;
    for (const report of stats.values()) {
        if (report.type === 'transport' && report.selectedCandidatePairId) pair = stats.get(report.selectedCandidatePairId);
    }
    if (!pair) return false;
    for (const id of [pair.localCandidateId, pair.remoteCandidateId]) {
        const candidate = stats.get(id);
        if (!candidate || candidate.candidateType === 'relay' || candidate.protocol !== 'udp')
            throw new Error('A direct UDP path could not be verified.');
    }
    return true;
}
export async function waitOpen(id) {
    const c = connection(id), end = performance.now() + 20000;
    while (c.dc?.readyState !== 'open' || !await direct(c)) {
        if (['failed', 'closed'].includes(c.pc.connectionState) || performance.now() > end)
            throw new Error('A direct WebRTC connection could not be established.');
        await delay(20);
    }
    const max = c.pc.sctp?.maxMessageSize;
    if (!max || max < 4096) throw new Error('The negotiated message limit is too small.');
    return Math.min(max, 262144);
}
export function attach(id, dotnet) {
    const c = connection(id);
    c.dotnet = dotnet;
    for (const bytes of c.queue.splice(0)) dotnet.invokeMethodAsync('Message', bytes).catch(() => close(id));
    if (c.dc.readyState !== 'open') dotnet.invokeMethodAsync('Closed').catch(() => {});
}
export function fingerprints(id) {
    const c = connection(id);
    return { local: fingerprint(c.pc.localDescription.sdp), remote: fingerprint(c.pc.remoteDescription.sdp) };
}
export async function send(id, bytes) {
    const c = connection(id), end = performance.now() + 10000;
    while (c.dc.readyState === 'open' && c.dc.bufferedAmount > 1048576) {
        if (performance.now() > end) throw new Error('WebRTC send backpressure timed out.');
        await delay(10);
    }
    if (c.dc.readyState !== 'open') throw new Error('The DataChannel is closed.');
    c.dc.send(bytes);
}
export function close(id) {
    const c = connections.get(id);
    if (!c) return;
    connections.delete(id);
    c.dotnet?.invokeMethodAsync('Closed').catch(() => {});
    c.dc?.close();
    c.pc.close();
}
