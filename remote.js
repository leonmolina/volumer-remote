// Phone remote page. Connects to the Volumer extension running in
// Chrome on the computer, over an encrypted WebRTC data channel set up through
// the PeerJS broker, and shows the same controls as the popup's tab list.
//
// The pairing comes from the QR code link: "#p=<peer id>&k=<key>". The part
// after "#" is never sent to the server hosting this page, and the key never
// leaves the phone: the handshake only sends proofs (lib/remote-auth.js).
//
// Published from the extension's repository (remote/), together with
// ./lib/volume-curve.js, ./lib/remote-auth.js, ./icons.js and
// ./vendor/peerjs.min.js (global Peer).

import {
  DEFAULT_VOLUME,
  clampVolume,
  positionToVolume,
  volumeToPosition,
  roundVolume,
} from './lib/volume-curve.js';
import { connectionFingerprints, createProof, importPairingKey, verifyProof } from './lib/remote-auth.js';
import { lineIcon } from './icons.js';

const SLIDER_MAX = 1000;
const SNAP_TO_DEFAULT = 4; // % around 100 that snaps to exactly 100 while dragging
const RECONNECT_DELAYS_MS = [1000, 2000, 4000, 8000, 15000];
const REQUEST_TIMEOUT_MS = 10000;
const REFRESH_DELAY_MS = 120;
const STORAGE_KEY = 'volumer-pairing';
// Saved before the rename to Volumer; still read so paired phones keep working.
const OLD_STORAGE_KEY = 'volume-wizard-pairing';
const BETA_DISMISSED_KEY = 'volumer-beta-dismissed';
const HINT = 'Open Volumer on this tab on your computer once to set its volume.';

const $ = (id) => document.getElementById(id);
const els = {
  connection: $('connection'),
  message: $('message'),
  messageText: $('message-text'),
  retry: $('retry'),
  problem: $('problem'),
  problemText: $('problem-text'),
  problemDetails: $('problem-details'),
  problemRetry: $('problem-retry'),
  betaCard: $('beta-card'),
  betaClose: $('beta-close'),
  content: $('content'),
  solo: $('solo'),
  tabs: $('tabs'),
  empty: $('empty'),
};

// ---------- pairing ----------

// From the link, remembered so the page keeps working without it. Once saved,
// the key is taken out of the address bar and history, so it doesn't show up
// in a screenshot, a shared link or the browser's history.
function readPairing() {
  const params = new URLSearchParams(location.hash.slice(1));
  const peerId = params.get('p');
  const key = params.get('k');
  if (peerId && key) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ peerId, key }));
      history.replaceState(null, '', location.pathname + location.search);
    } catch {
      // Private browsing: works for this visit only, so keep the link.
    }
    return { peerId, key };
  }
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? localStorage.getItem(OLD_STORAGE_KEY));
    if (saved?.peerId && saved?.key) return saved;
  } catch {
    // Nothing saved.
  }
  return null;
}

// ---------- beta card ----------

// Shown until closed. If storage is unavailable it just comes back next visit.
function initBetaCard() {
  try {
    if (localStorage.getItem(BETA_DISMISSED_KEY)) return;
  } catch {
    // Show it.
  }
  els.betaCard.hidden = false;
  els.betaClose.addEventListener('click', () => {
    els.betaCard.hidden = true;
    try {
      localStorage.setItem(BETA_DISMISSED_KEY, '1');
    } catch {
      // Private browsing: hidden for this visit only.
    }
  });
}

// ---------- status ----------

function setConnection(state, text) {
  els.connection.dataset.state = state;
  els.connection.textContent = text;
}

function showMessage(text, { retry = false } = {}) {
  els.messageText.textContent = text;
  els.retry.hidden = !retry;
  els.message.hidden = false;
  els.content.hidden = true;
}

function showContent() {
  els.message.hidden = true;
  els.content.hidden = false;
}

// ---------- diagnosis ----------
//
// Each connection attempt records how far it got, so a failure can say which
// step is broken instead of only "Reconnecting…": a screenshot of the phone is
// then enough to tell a blocked service from a network that blocks WebRTC.

const PROBLEMS = {
  webrtc:
    "This browser can't make direct connections (WebRTC is off or missing). On iPhone, Lockdown Mode can cause this. Try Safari, with Lockdown Mode off.",
  service:
    "Can't reach the connection service (0.peerjs.com). A VPN, ad or DNS blocker, iCloud Private Relay or a network filter on this phone may be blocking it. Turn those off, or try another network.",
  direct:
    "Found your computer, but couldn't connect to it directly. This network may block it: switch between Wi-Fi and mobile data, or turn off any VPN.",
  handshake:
    "Reached your computer, but Volumer didn't answer. Turn Phone remote off and on again in its settings.",
  untrusted:
    "The connection to your computer couldn't be verified, so it was closed to keep it private. Something on this network may be intercepting it: try another network.",
  busy: 'Too many phones are connected to your computer. Close Volumer on another phone and try again.',
};

// PeerJS errors that mean the broker connection itself failed.
const SERVICE_ERRORS = new Set(['network', 'server-error', 'socket-error', 'socket-closed', 'disconnected']);

const hasWebRTC = typeof RTCPeerConnection !== 'undefined';

let diagnosis = null; // { step, ice, gathering, candidates } for the current attempt

function startDiagnosis() {
  diagnosis = { step: 'service', started: Date.now(), ice: '-', gathering: '-', candidates: {}, remote: null, serviceLost: null };
}

// Which addresses the computer sent, read just before giving up: none means
// they never arrived (the service dropped first); some means they did but no
// pair of addresses worked, so only a relay (TURN) server would help.
async function recordRemoteCandidates(pc) {
  const d = diagnosis;
  if (!pc || !d || pc.signalingState === 'closed') return;
  try {
    const remote = {};
    (await pc.getStats()).forEach((report) => {
      if (report.type === 'remote-candidate') remote[report.candidateType] = (remote[report.candidateType] ?? 0) + 1;
    });
    d.remote = remote;
  } catch {
    // Stats unavailable: the details show "-".
  }
}

// Records which kinds of network addresses the phone found (host: local,
// srflx: public via STUN, relay: via TURN) and how far the link got.
function watchIce(pc) {
  const d = diagnosis;
  if (!pc || !d) return;
  d.ice = pc.iceConnectionState;
  d.gathering = pc.iceGatheringState;
  pc.addEventListener('icecandidate', ({ candidate }) => {
    const type = candidate?.type ?? /\btyp (\w+)/.exec(candidate?.candidate ?? '')?.[1];
    if (type) d.candidates[type] = (d.candidates[type] ?? 0) + 1;
  });
  pc.addEventListener('iceconnectionstatechange', () => (d.ice = pc.iceConnectionState));
  pc.addEventListener('icegatheringstatechange', () => (d.gathering = pc.iceGatheringState));
}

function failedStep(error) {
  if (!hasWebRTC || error?.type === 'browser-incompatible') return 'webrtc';
  const step = diagnosis?.step ?? 'service';
  // Losing the service after it already put us in touch with the computer
  // means the direct connection never finished: that is the step to report.
  if (SERVICE_ERRORS.has(error?.type) && step === 'direct') return 'direct';
  if (SERVICE_ERRORS.has(error?.type)) return 'service';
  if (error?.type === 'untrusted' || error?.type === 'busy') return error.type;
  return step;
}

function diagnosisDetails(step, error) {
  const d = diagnosis ?? {};
  const count = (found) =>
    found ? ['host', 'srflx', 'relay'].map((type) => `${type} ${found[type] ?? 0}`).join(', ') : '-';
  const seconds = (at) => (at ? `${((at - d.started) / 1000).toFixed(1)}s` : '-');
  return [
    `Step: ${step}`,
    `Error: ${error?.type || error?.message || error || '-'}`,
    `ICE: ${d.ice ?? '-'} (gathering ${d.gathering ?? '-'})`,
    `Candidates: ${count(d.candidates)}`,
    `Computer candidates: ${count(d.remote)}`,
    `Service lost after: ${seconds(d.serviceLost)}`,
    `WebRTC: ${hasWebRTC ? 'yes' : 'no'} · Online: ${navigator.onLine ? 'yes' : 'no'}`,
    `Browser: ${navigator.userAgent}`,
  ].join('\n');
}

function showProblem(step, error) {
  const details = diagnosisDetails(step, error);
  console.warn(`Volumer remote: connection failed\n${details}`);
  els.problemText.textContent = PROBLEMS[step];
  els.problemDetails.textContent = details;
  els.problem.hidden = false;
  // Replaces "Connecting to your computer…"; a tab list already shown stays.
  if (els.content.hidden) els.message.hidden = true;
}

function hideProblem() {
  els.problem.hidden = true;
}

// ---------- connection ----------
//
// One connection attempt at a time. The PeerJS broker is only needed to set
// up the data connection: once the extension has accepted us, broker problems
// are ignored. Phones cut network connections in the background, so a
// heartbeat (and a check when the page comes back) replaces a dead connection.

const PING_INTERVAL_MS = 4000;
const SILENCE_LIMIT_MS = 10000; // nothing heard for this long while visible: connection is dead
const RESUME_CHECK_MS = 2500; // after coming back, wait this long for an answer to a ping
const CONNECT_TIMEOUT_MS = 15000;
const QUICK_DROP_MS = 5000; // dropped this soon after connecting: back off before retrying

// Identifies this page to the extension, which closes this phone's older
// connections when it reconnects.
const phoneId = [...crypto.getRandomValues(new Uint8Array(8))]
  .map((b) => b.toString(16).padStart(2, '0'))
  .join('');

let pairing = null;
let peer = null;
let conn = null; // the connection the extension accepted
let accepted = false;
let acceptedAt = 0;
let denied = false;
let connecting = false;
let attempt = 0;
let reconnectTimer = null;
let heartbeatTimer = null;
let lastHeard = 0;
let nextRequestId = 1;
const pending = new Map(); // request id → { resolve, reject, timer }

function failPending(reason) {
  for (const { reject, timer } of pending.values()) {
    clearTimeout(timer);
    reject(new Error(reason));
  }
  pending.clear();
}

function scheduleReconnect() {
  if (denied) return;
  clearTimeout(reconnectTimer);
  const delay = RECONNECT_DELAYS_MS[Math.min(attempt, RECONNECT_DELAYS_MS.length - 1)];
  attempt += 1;
  reconnectTimer = setTimeout(connect, delay);
}

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), ms)),
  ]);
}

// An open Peer, registered with the broker. One that lost the broker (e.g.
// while the phone was asleep) is replaced by a fresh one with a new ID, since
// re-registering the old ID can fail with "ID taken" and destroy it.
function openPeer() {
  if (peer?.open && !peer.destroyed) return Promise.resolve(peer);
  peer?.destroy();
  const p = new Peer({ debug: 0 });
  peer = p;
  return new Promise((resolve, reject) => {
    p.once('open', () => resolve(p));
    p.once('error', reject);
  });
}

// Opens a data connection to the extension and waits until it accepts the key.
function openDataConnection(p) {
  return new Promise((resolve, reject) => {
    const c = p.connect(pairing.peerId, { reliable: true });
    const pc = c.peerConnection;
    watchIce(pc);
    let settled = false;
    let failing = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      p.off('error', onPeerError);
      fn(value);
    };
    const fail = async (error) => {
      if (settled || failing) return;
      failing = true;
      await recordRemoteCandidates(pc);
      if (settled) return; // accepted while the stats were read
      settle(reject, error);
      c.close();
    };
    const timer = setTimeout(() => fail(new Error('timeout')), CONNECT_TIMEOUT_MS);
    // "peer-unavailable" (computer offline) is reported on the Peer, not the
    // connection. Losing the service is not fatal here: it has already passed
    // our offer on, and the direct connection may still finish without it.
    const onPeerError = (error) => {
      if (SERVICE_ERRORS.has(error?.type)) {
        if (diagnosis && !diagnosis.serviceLost) diagnosis.serviceLost = Date.now();
        return;
      }
      fail(error);
    };
    p.on('error', onPeerError);
    pc?.addEventListener('iceconnectionstatechange', () => {
      if (pc.iceConnectionState === 'failed') fail(Object.assign(new Error('Direct connection failed'), { type: 'ice-failed' }));
    });

    // Proofs cover both ends' certificates as this phone sees them, phone first.
    let fingerprints = null;
    c.on('open', async () => {
      if (diagnosis) diagnosis.step = 'handshake';
      fingerprints = connectionFingerprints(pc);
      if (!fingerprints) {
        fail(Object.assign(new Error('No certificate fingerprints'), { type: 'untrusted' }));
        return;
      }
      const proof = await createProof(pairing.cryptoKey, 'phone', fingerprints.local, fingerprints.remote);
      c.send({ type: 'hello', proof, phone: phoneId });
    });
    let checkingWelcome = false;
    c.on('data', async (message) => {
      if (!settled) {
        if (message?.type === 'welcome' && fingerprints && !checkingWelcome) {
          checkingWelcome = true;
          // The computer proves it knows the key too, so no one can pose as it.
          const trusted = await verifyProof(
            pairing.cryptoKey,
            message.proof,
            'computer',
            fingerprints.local,
            fingerprints.remote,
          ).catch(() => false);
          if (trusted) settle(resolve, c);
          else fail(Object.assign(new Error('Computer proof did not match'), { type: 'untrusted' }));
        } else if (message?.type === 'denied') {
          denied = true;
          fail(new Error('denied'));
        } else if (message?.type === 'busy') {
          fail(Object.assign(new Error('Too many phones'), { type: 'busy' }));
        }
        return;
      }
      if (c === conn) {
        lastHeard = Date.now();
        handleMessage(message);
      }
    });
    const closed = () => {
      if (!settled) fail(new Error('closed'));
      else if (c === conn) connectionLost();
    };
    c.on('close', closed);
    c.on('error', closed);
  });
}

async function connect() {
  clearTimeout(reconnectTimer);
  if (denied || connecting || accepted || !pairing) return;
  // Not while the page is in the background: the extension would drop a
  // silent phone again anyway. Coming back to the page reconnects.
  if (document.visibilityState === 'hidden') return;
  connecting = true;
  setConnection('connecting', attempt > 0 || !els.content.hidden ? 'Reconnecting…' : 'Connecting…');
  startDiagnosis();
  try {
    const p = await withTimeout(openPeer(), CONNECT_TIMEOUT_MS);
    diagnosis.step = 'direct';
    conn = await openDataConnection(p);
    accepted = true;
    acceptedAt = Date.now();
    lastHeard = acceptedAt;
    setConnection('connected', 'Connected');
    hideProblem();
    startHeartbeat();
    refresh();
  } catch (error) {
    if (denied) {
      hideProblem();
      setConnection('error', 'Not paired');
      showMessage('This link is no longer valid. Scan the QR code in Volumer’s settings again.');
      return;
    }
    if (error?.type === 'peer-unavailable') {
      hideProblem();
      setConnection('error', 'Computer offline');
      if (els.content.hidden) {
        showMessage(
          "Can't reach your computer. Check that Chrome is open there and that Phone remote is on in Volumer's settings.",
          { retry: true },
        );
      }
    } else {
      const step = failedStep(error);
      showProblem(step, error);
      if (step === 'webrtc') {
        setConnection('error', 'Not supported');
        return; // retrying can't help
      }
      // A broker or network problem: start from a fresh Peer next time.
      peer?.destroy();
      peer = null;
      setConnection('connecting', 'Reconnecting…');
    }
    scheduleReconnect();
  } finally {
    connecting = false;
  }
}

function connectionLost() {
  if (!accepted) return;
  accepted = false;
  const old = conn;
  conn = null;
  old?.close();
  stopHeartbeat();
  failPending('Disconnected');
  setConnection('connecting', 'Reconnecting…');
  if (Date.now() - acceptedAt < QUICK_DROP_MS) {
    scheduleReconnect(); // something keeps dropping it: don't hammer
  } else {
    attempt = 0;
    connect();
  }
}

function startHeartbeat() {
  stopHeartbeat();
  heartbeatTimer = setInterval(() => {
    // Phones throttle hidden pages; the check on coming back covers that time.
    if (!accepted || document.visibilityState !== 'visible') return;
    if (Date.now() - lastHeard > SILENCE_LIMIT_MS) {
      connectionLost();
      return;
    }
    conn.send({ type: 'ping' });
  }, PING_INTERVAL_MS);
}

function stopHeartbeat() {
  clearInterval(heartbeatTimer);
}

function handleMessage(message) {
  if (message?.type === 'changed') {
    scheduleRefresh();
    return;
  }
  if (message?.type === 'pong') return; // lastHeard is already updated
  const request = pending.get(message?.id);
  if (!request) return;
  pending.delete(message.id);
  clearTimeout(request.timer);
  if (message.ok) request.resolve(message.result);
  else request.reject(new Error(message.error || 'Command failed'));
}

function request(type, params = {}) {
  return new Promise((resolve, reject) => {
    if (!accepted || !conn?.open) {
      reject(new Error('Not connected'));
      return;
    }
    const id = nextRequestId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('No answer from your computer'));
    }, REQUEST_TIMEOUT_MS);
    pending.set(id, { resolve, reject, timer });
    conn.send({ id, type, ...params });
  });
}

// Coming back to the page: reconnect, or check the connection survived.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible' || !pairing || denied) return;
  if (!accepted) {
    attempt = 0;
    connect();
    return;
  }
  const sentAt = Date.now();
  lastHeard = sentAt - 1; // so only an answer from now on counts
  try {
    conn.send({ type: 'ping' });
  } catch {
    connectionLost();
    return;
  }
  setTimeout(() => {
    if (accepted && lastHeard < sentAt) connectionLost();
  }, RESUME_CHECK_MS);
});

function retryNow() {
  attempt = 0;
  connect();
}
els.retry.addEventListener('click', retryNow);
els.problemRetry.addEventListener('click', retryNow);

// ---------- tab list ----------

const rows = new Map(); // tabId → row state
let soloActive = false;
let refreshTimer = null;

function isSafeIconUrl(url) {
  return /^(https?:|data:image\/)/.test(url ?? '');
}

function element(tag, className, attributes = {}) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

// One request in flight per tab; while busy only the latest is kept.
function createSender(row) {
  let busy = false;
  let next = null;
  return function send(command) {
    if (busy) {
      next = command;
      return;
    }
    busy = true;
    request(command.type, { tabId: row.tab.id, volume: command.volume })
      .then((result) => {
        row.captured = result.captured;
        row.error = '';
      })
      .catch((error) => {
        if (/activeTab|not been invoked|permission/i.test(error.message)) {
          row.controllable = false;
          row.volume = DEFAULT_VOLUME;
        } else {
          row.error = error.message;
        }
      })
      .finally(() => {
        busy = false;
        renderRow(row);
        if (next) {
          const queued = next;
          next = null;
          send(queued);
        }
      });
  };
}

function createRow(tab) {
  const row = { tab, volume: tab.volume, captured: tab.captured, controllable: tab.controllable, dragging: false, error: '' };

  const li = element('li', 'tab');
  const head = element('div', 'tab-head');
  const favicon = element('img', 'favicon', { alt: '', width: '18', height: '18' });
  const fallback = element('span', 'favicon favicon-fallback');
  fallback.innerHTML = lineIcon('speaker', 16, 2);
  favicon.addEventListener('error', () => {
    favicon.hidden = true;
    fallback.hidden = false;
  });
  const title = element('span', 'title');
  const titleText = element('span', 'title-text');
  title.append(titleText);
  const chip = element('span', 'chip');
  chip.textContent = 'On screen';
  const mute = element('button', 'mute', { type: 'button' });
  head.append(favicon, fallback, title, chip, mute);

  const controls = element('div', 'controls');
  const slider = element('input', 'slider', { type: 'range', min: '0', max: String(SLIDER_MAX), step: '1' });
  const value = element('span', 'value');
  const reset = element('button', 'reset', { type: 'button', 'aria-label': 'Reset to default' });
  reset.innerHTML = lineIcon('reset', 20, 2);
  controls.append(slider, value, reset);

  const hint = element('p', 'hint');
  hint.textContent = HINT;
  const error = element('p', 'error', { role: 'status' });

  li.append(head, controls, hint, error);
  Object.assign(row, { el: li, favicon, fallback, title, titleText, chip, mute, controls, slider, value, reset, hint, errorEl: error });
  row.send = createSender(row);

  const setMute = (muted) => {
    if (row.tab.muted === muted) return;
    row.tab.muted = muted;
    renderRow(row);
    request('set-muted', { tabId: row.tab.id, muted }).catch((err) => {
      row.tab.muted = !muted;
      row.error = err.message;
      renderRow(row);
    });
  };
  mute.addEventListener('click', () => setMute(!row.tab.muted));

  slider.addEventListener('input', () => {
    let volume = positionToVolume(Number(slider.value) / SLIDER_MAX);
    if (Math.abs(volume - DEFAULT_VOLUME) < SNAP_TO_DEFAULT) volume = DEFAULT_VOLUME;
    row.volume = volume;
    setMute(false); // changing the volume unmutes, as in the popup
    renderRow(row, { fromSlider: true });
    row.send({ type: 'set-volume', volume });
  });
  slider.addEventListener('pointerdown', () => {
    row.dragging = true;
    window.addEventListener('pointerup', () => (row.dragging = false), { once: true });
    window.addEventListener('pointercancel', () => (row.dragging = false), { once: true });
  });

  reset.addEventListener('click', () => {
    row.volume = DEFAULT_VOLUME;
    setMute(false);
    renderRow(row);
    row.send({ type: 'reset' });
  });

  return row;
}

function renderRow(row, { fromSlider = false } = {}) {
  const { tab } = row;
  row.titleText.textContent = tab.title;
  row.chip.hidden = !tab.current;
  row.el.classList.toggle('on-screen', Boolean(tab.current));

  const icon = isSafeIconUrl(tab.favIconUrl) ? tab.favIconUrl : '';
  if (icon && row.favicon.getAttribute('src') !== icon) {
    row.favicon.hidden = false;
    row.fallback.hidden = true;
    row.favicon.src = icon;
  } else if (!icon) {
    row.favicon.hidden = true;
    row.fallback.hidden = false;
  }

  row.mute.innerHTML = lineIcon(tab.muted ? 'speakerMuted' : 'speaker', 20, 2);
  row.mute.setAttribute('aria-pressed', String(tab.muted));
  row.mute.setAttribute('aria-label', tab.muted ? 'Unmute tab' : 'Mute tab');
  row.el.classList.toggle('muted', tab.muted);

  const rounded = roundVolume(row.volume);
  row.controls.hidden = !row.controllable;
  row.hint.hidden = row.controllable;
  if (!fromSlider) row.slider.value = String(Math.round(volumeToPosition(clampVolume(row.volume)) * SLIDER_MAX));
  row.slider.style.setProperty('--p', String(Number(row.slider.value) / SLIDER_MAX));
  row.slider.setAttribute('aria-label', `Volume of ${tab.title}`);
  row.slider.setAttribute('aria-valuetext', `${rounded}%`);
  // Muted keeps the volume (unmuting returns to it), so only the label changes.
  row.value.textContent = tab.muted ? 'Muted' : `${rounded}%`;
  row.reset.classList.toggle('unused', !row.captured);
  row.reset.disabled = !row.captured;

  row.errorEl.textContent = row.error;
  row.errorEl.hidden = !row.error;
}

function renderSolo(tabs) {
  els.solo.setAttribute('aria-checked', String(soloActive));
  const onScreen = tabs.find((tab) => tab.current);
  const othersPlaying = tabs.some((tab) => !tab.current && !tab.muted && (tab.audible || tab.captured));
  els.solo.disabled = !soloActive && !othersPlaying && !onScreen?.muted;
}

async function refresh() {
  let data;
  try {
    data = await request('list');
  } catch {
    return; // The connection handling shows the problem.
  }
  showContent();
  soloActive = data.soloActive;

  const seen = new Set();
  data.tabs.forEach((tab, index) => {
    seen.add(tab.id);
    let row = rows.get(tab.id);
    if (row) {
      row.tab = tab;
      if (!row.dragging) {
        row.volume = tab.volume;
        row.captured = tab.captured;
        row.controllable = tab.controllable;
      }
    } else {
      row = createRow(tab);
      rows.set(tab.id, row);
    }
    renderRow(row);
    if (els.tabs.children[index] !== row.el) els.tabs.insertBefore(row.el, els.tabs.children[index] ?? null);
  });
  for (const [id, row] of rows) {
    if (!seen.has(id)) {
      row.el.remove();
      rows.delete(id);
    }
  }
  els.empty.hidden = rows.size > 0;
  renderSolo(data.tabs);
}

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refresh, REFRESH_DELAY_MS);
}

els.solo.addEventListener('click', async () => {
  els.solo.disabled = true;
  try {
    ({ active: soloActive } = await request('solo-toggle'));
  } catch {
    // Shown by the refresh below.
  }
  refresh();
});

// ---------- start ----------

// Another site could show this page in a frame and trick taps on it. GitHub
// Pages can't send a header to forbid that, so the page refuses to run framed.
const framed = window.top !== window.self;

if (!framed) initBetaCard();
pairing = framed ? null : readPairing();
if (pairing) {
  try {
    pairing.cryptoKey = await importPairingKey(pairing.key);
  } catch {
    pairing = null; // no WebCrypto (not a secure context): treated as unpaired
  }
}
if (framed) {
  setConnection('error', 'Blocked');
  showMessage('Open this page directly in your browser, not inside another site.');
} else if (!pairing) {
  setConnection('error', 'Not paired');
  showMessage(
    'To pair this phone, open Volumer on your computer, go to Settings, turn on Phone remote and scan the QR code.',
  );
} else if (!hasWebRTC) {
  setConnection('error', 'Not supported');
  startDiagnosis();
  showProblem('webrtc');
} else {
  showMessage('Connecting to your computer…');
  connect();
}
