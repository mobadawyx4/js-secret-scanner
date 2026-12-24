// Corpus: static template literal.
const templated = `{{TEST_CORPUS_SK_TEMPLATE}}`;
const dynamic = `Bearer ${token}`;
fetch(`/api/corpus/template/${id}/items?limit=20`, { method: "GET" });
