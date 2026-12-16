// PrivABAC TLSNotary browser-extension plugin sketch.
// This is intentionally a template because the exact Facebook endpoint must be
// validated under the same app/RP context as zkLogin. Do not use it to scrape
// data without user consent or outside platform terms.

const { div, button, openWindow, useRequests, useState, setState, prove, done } = env;

const TARGET = 'https://www.facebook.com/api/graphql-or-profile-endpoint-demo';
const VERIFIER_URL = 'wss://demo.tlsnotary.org/notary';
const PROXY_URL = 'wss://demo.tlsnotary.org/proxy?token=www.facebook.com';

function main() {
  const status = useState('status', 'idle');
  return div({ style: { padding: '12px' } }, [
    div({}, [`PrivABAC Facebook profile proof template: ${status}`]),
    button({ onclick: 'openFacebook' }, ['Open Facebook endpoint']),
    button({ onclick: 'generateProof' }, ['Generate TLSNotary proof'])
  ]);
}

async function openFacebook() {
  setState('status', 'opening account endpoint');
  await openWindow(TARGET, { width: 900, height: 700, showOverlay: true });
  setState('status', 'endpoint opened; ensure you are logged in and approve only intended disclosure');
}

async function generateProof() {
  setState('status', 'proving');
  const proof = await prove(
    {
      url: TARGET,
      method: 'GET',
      headers: { 'accept': 'application/json' }
    },
    {
      verifierUrl: VERIFIER_URL,
      proxyUrl: PROXY_URL,
      maxRecvData: 65536,
      maxSentData: 8192,
      handlers: [
        { type: 'SENT', part: 'REQUEST_TARGET', action: 'REVEAL' },
        { type: 'SENT', part: 'HEADERS', action: 'PEDERSEN', params: { key: 'Cookie' } },
        { type: 'RECV', part: 'STATUS_CODE', action: 'REVEAL' },
        { type: 'RECV', part: 'BODY', action: 'REVEAL', params: { type: 'json', path: 'account.app_scoped_subject' } },
        { type: 'RECV', part: 'BODY', action: 'REVEAL', params: { type: 'json', path: 'profile.name' } },
        { type: 'RECV', part: 'BODY', action: 'REVEAL', params: { type: 'json', path: 'profile.age' } },
        { type: 'RECV', part: 'BODY', action: 'REVEAL', params: { type: 'json', path: 'profile.city' } },
        { type: 'RECV', part: 'BODY', action: 'REVEAL', params: { type: 'json', path: 'profile.friends' } }
      ],
      sessionData: {
        protocol: 'PrivABAC',
        profile: 'facebook-demo',
        mode: 'mpc-tls-preferred',
        warning: 'endpoint and same-subject binding must be validated before production'
      }
    }
  );
  setState('status', 'done');
  await done(proof);
}

export default { main, openFacebook, generateProof };
