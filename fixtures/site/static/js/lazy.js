/* lazy chunk loaded through dynamic import() */
export const flags = { featureFlag: "FEATURE_NEW_DASHBOARD" };
export function loadReport(id, include) {
  return fetch(`/api/reports/${id}/export?format=csv&include=${include}`);
}
export const apiSecret = "{{TEST_FIXTURE_SK_LAZY}}";
export const storage = {
  publicClientId: "{{TEST_FIXTURE_OAUTH_LAZY}}"
};
