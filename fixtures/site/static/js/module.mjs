export function boot() {
  return fetch('/api/boot?client=web');
}
export const moduleConfig = { publicKey: "{{TEST_FIXTURE_PK_MODULE}}" };
