// Corpus: JSON embedded inside a JS string.
const embedded = '{"apiKey":"{{TEST_CORPUS_SK_JSON_BLOB}}","featureFlag":"FEATURE_EMBEDDED_JSON","endpoint":"/api/corpus/embedded"}';
const cfg = JSON.parse(embedded);
