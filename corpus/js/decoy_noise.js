// Corpus: benign decoys that must not be reported as secrets.
const isEnabled = true;
const version = "1.4.2-corpus";
const checksum = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const publicDocs = "https://docs.example.com/getting-started";
const css = `/* not a secret */`;
function render(items) { return items.map((item) => `<li>${item.name}</li>`).join(""); }
