/* vendor bundle: generated file. Secrets live below line 1 because line 1 is source-mapped. */
(function () {
  var legacyUrl = '/api/v1/legacy?format=json&limit=10';
  var cfg = { webhookSecret: "{{TEST_FIXTURE_WHSEC_VENDOR}}" };
  var privateKey = "{{TEST_FIXTURE_PRIVATE_KEY_JS}}";
  function legacy() { return fetch(legacyUrl); }
  window.legacyFixture = legacy;
})();
//# sourceMappingURL=vendor.js.map
