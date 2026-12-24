// Corpus: plain literals, env object, comments, decoys.
const config = {
  stripeSecretKey: "{{TEST_CORPUS_SK_PLAIN}}",
  databaseUrl: "{{TEST_CORPUS_DB_URI}}",
  jwtSigningSecret: "corpus_jwt_signing_9f8e7d6c5b4a3210fedcba98",
  publicClientId: "{{TEST_CORPUS_OAUTH}}",
  firebase: { apiKey: "{{TEST_CORPUS_FIREBASE}}" },
  stripePublishable: "{{TEST_CORPUS_PK}}",
  sentryDsn: "{{TEST_CORPUS_SENTRY}}",
  analytics: "{{TEST_CORPUS_ANALYTICS}}",
  placeholder: "your_api_key_here",
  exampleKey: "{{TEST_CORPUS_SK_DECOY}}",
  notASecretUuid: "123e4567-e89b-12d3-a456-426614174000"
};
// TODO: remove debug endpoint before launch
const debugPath = "/__debug/vars";
const flag = "FEATURE_CORPUS_CHECKOUT";
const role = "ROLE_CORPUS_ADMIN";
const internalApi = "https://staging-api.corpus.internal/v2";
