// Corpus: endpoint and GraphQL extraction shapes.
fetch("/api/corpus/users/" + id + "?include=roles&expand=profile", {
  method: "GET",
  headers: { "Authorization": "Bearer " + token, "X-Request-ID": rid }
});
fetch("/api/corpus/users", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
  body: JSON.stringify({ email: payload.email, displayName: payload.name, role: payload.role })
});
axios.post("/api/corpus/orders", { sku: "x", quantity: 1 });
xhr.open("DELETE", "/api/corpus/orders/{id}");
const socket = new WebSocket("wss://socket.corpus.example/socket");
fetch("/graphql", {
  method: "POST",
  headers: { "Authorization": `Bearer ${token}` },
  body: JSON.stringify({ query: `query CorpusUser($id: ID!) { user(id: $id) { id email role } }`, variables: { id } })
});
const outOfScopeReference = fetch("https://outside.example.net/api/not-collected");
