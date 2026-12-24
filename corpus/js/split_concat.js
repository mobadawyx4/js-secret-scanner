// Corpus: split and concatenated literals.
const webhookSecret = "{{TEST_CONCAT_WHSEC_PREFIX}}" + "{{TEST_CONCAT_WHSEC_BODY1}}" + "{{TEST_CONCAT_WHSEC_BODY2}}";
const stripeKey = "{{TEST_CONCAT_STRIPE_PREFIX}}" +
  ("{{TEST_CONCAT_STRIPE_BODY}}".slice(0)); // dynamic call is not concatenated
fetch("/api/corpus/concat?mode=split");
