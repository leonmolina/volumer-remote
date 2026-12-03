// Pairing handshake between the phone remote page (remote/remote.js) and the
// extension (offscreen-remote.js). Shared by both; the remote page gets a copy
// (scripts/build-remote.sh).
//
// The two meet through the PeerJS broker, a third-party service that relays
// the WebRTC offer and answer. Those carry each end's DTLS certificate
// fingerprint, so a broker (or anyone posing as the computer's peer ID) could
// sit in the middle and read everything. To rule that out, neither end ever
// sends the pairing key. Each proves it knows the key with an HMAC over both
// fingerprints as it sees them. With someone in the middle, the two ends see
// different fingerprints, the proofs don't match and the connection is dropped.

const PROTOCOL = 'volumer-remote-v1';
const encoder = new TextEncoder();

// "sha-256 AB:CD:…" from an SDP, or null.
export function sdpFingerprint(sdp) {
  const match = /^a=fingerprint:(\S+) ([0-9A-Fa-f:]+)\s*$/m.exec(sdp ?? '');
  return match ? `${match[1].toLowerCase()} ${match[2].toUpperCase()}` : null;
}

// Both certificate fingerprints of an RTCPeerConnection, from this end's view.
export function connectionFingerprints(pc) {
  const local = sdpFingerprint((pc?.currentLocalDescription ?? pc?.localDescription)?.sdp);
  const remote = sdpFingerprint((pc?.currentRemoteDescription ?? pc?.remoteDescription)?.sdp);
  return local && remote ? { local, remote } : null;
}

export function importPairingKey(key) {
  return crypto.subtle.importKey('raw', encoder.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
    'verify',
  ]);
}

// role: who is proving ('phone' or 'computer'). The phone's fingerprint always
// comes first, so both ends build the same text.
function proofInput(role, phoneFingerprint, computerFingerprint) {
  return encoder.encode(`${PROTOCOL}|${role}|${phoneFingerprint}|${computerFingerprint}`);
}

function toHex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length !== 64 || !/^[0-9a-f]+$/.test(hex)) return null;
  return Uint8Array.from(hex.match(/../g), (byte) => parseInt(byte, 16));
}

export async function createProof(cryptoKey, role, phoneFingerprint, computerFingerprint) {
  const mac = await crypto.subtle.sign('HMAC', cryptoKey, proofInput(role, phoneFingerprint, computerFingerprint));
  return toHex(mac);
}

// Constant-time comparison is done by WebCrypto.
export async function verifyProof(cryptoKey, proof, role, phoneFingerprint, computerFingerprint) {
  const bytes = fromHex(proof);
  if (!bytes || !phoneFingerprint || !computerFingerprint) return false;
  return crypto.subtle.verify('HMAC', cryptoKey, bytes, proofInput(role, phoneFingerprint, computerFingerprint));
}
