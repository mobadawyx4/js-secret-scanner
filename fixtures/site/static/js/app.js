/* Fixture application bundle: public config, planted secrets, endpoints and out-of-scope references. */
const firebaseConfig = {
  apiKey: "{{FIREBASE_KEY}}",
  authDomain: "fixture-app.firebaseapp.com",
  projectId: "fixture-app",
  storageBucket: "fixture-app.appspot.com",
  messagingSenderId: "123456789012",
  appId: "1:123456789012:web:abcdef1234567890"
};
const stripePk = "{{TEST_FIXTURE_PK_APP}}";
const sentryDsn = "{{TEST_FIXTURE_SENTRY_APP}}";
const analyticsId = "{{TEST_FIXTURE_ANALYTICS_APP}}";
const bearerLiteral = "{{TEST_FIXTURE_BEARER_APP}}";
const service = { apiKey: "{{TEST_FIXTURE_SK_APP}}" };
const jwtSigningSecret = "jwt_fixture_signing_9f8e7d6c5b4a3210fedcba987654";
const env = {
  databaseUrl: "{{TEST_FIXTURE_DB_URI_APP}}",
  debug: "/__debug/vars",
  internalApi: "https://staging-api.fixture.internal/v2",
  webhookSecret: "{{TEST_FIXTURE_WHSEC_APP}}"
};
const ws = new Worker('/static/js/worker.js');
navigator.serviceWorker.register('/sw.js');
import('/redirect-js-out');
import('/static/js/lazy.js');
async function loadUser(id) {
  const res = await fetch('/api/users/' + id + '?include=roles&expand=profile', {
    method: 'GET',
    headers: { 'Authorization': 'Bearer ' + token, 'X-Request-ID': rid }
  });
  return res.json();
}
function saveUser(payload) {
  return fetch('/api/users/profile', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify({ email: payload.email, displayName: payload.name, role: payload.role })
  });
}
const graphql = (id) => fetch('/graphql', {
  method: 'POST',
  headers: { 'Authorization': `Bearer ${token}` },
  body: JSON.stringify({ query: `query GetUser($id: ID!) { user(id: $id) { id email role } }`, variables: { id } })
});
const socket = new WebSocket('wss://realtime.example.com/socket');
fetch('{{OUT_OF_SCOPE}}/api/out-of-scope');
import('{{OUT_OF_SCOPE}}/js/out-of-scope-chunk.js');
const jsonConfig = fetch('/config.json').then(function (r) { return r.json(); });
const manifest = fetch('/asset-manifest.json');
const pickle = { role: "ROLE_SUPER_ADMIN", featureFlag: "FEATURE_CHECKOUT_V2", triage: "TODO remove debug only" };
