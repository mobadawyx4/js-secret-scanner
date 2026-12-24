// Corpus: String.fromCharCode reconstruction.
const stripeSecret = String.fromCharCode({{TEST_CORPUS_CHARCODE_STRIPE_ARGS}});
fetch("/api/corpus/charcode");
