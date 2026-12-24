// Corpus: base64-encoded credential with contextual key name.
const apiKey = atob("{{TEST_CORPUS_B64_STRIPE}}");
fetch("/api/corpus/base64");
