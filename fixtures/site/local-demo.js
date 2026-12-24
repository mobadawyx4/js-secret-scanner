/*
 * Offline-demo-only values for `python3 bundlescope.py --local-dir fixtures/site`.
 *
 * This file is intentionally NOT referenced by index.html, the manifest, or any
 * fixture bundle, so the HTTP fixture server and benchmark never collect it and
 * their expected counts stay unchanged. Literal partner-shaped synthetic values
 * in the rest of fixtures/site are placeholders that the fixture server
 * materializes at serve time; a raw --local-dir scan cannot see those
 * substitutions. These generic synthetic credentials are not partner formats,
 * but BundleScope's normal credential rules detect them so the offline demo
 * still exercises secret findings (and keeps the demo finding count stable).
 */
const demoApiKey01 = "SYNTHETIC_DEMO_CREDENTIAL_01_ALPHA9F8E7D6C";
const demoSecret02 = "SYNTHETIC_DEMO_CREDENTIAL_02_BRAVO8E7D6C5B";
const demoToken03 = "SYNTHETIC_DEMO_CREDENTIAL_03_CHARLIE7D6C5B4A";
const demoApiKey04 = "SYNTHETIC_DEMO_CREDENTIAL_04_DELTA6C5B4A39";
const demoSecret05 = "SYNTHETIC_DEMO_CREDENTIAL_05_ECHO5B4A3928";
const demoToken06 = "SYNTHETIC_DEMO_CREDENTIAL_06_FOXTROT4A392817";
const demoApiKey07 = "SYNTHETIC_DEMO_CREDENTIAL_07_GOLF39281706";
const demoSecret08 = "SYNTHETIC_DEMO_CREDENTIAL_08_HOTEL281706F5";
const demoToken09 = "SYNTHETIC_DEMO_CREDENTIAL_09_INDIA1706F5E4";
const demoApiKey10 = "SYNTHETIC_DEMO_CREDENTIAL_10_JULIET06F5E4D3";
const demoSecret11 = "SYNTHETIC_DEMO_CREDENTIAL_11_KILO5E4D3C2";
const demoToken12 = "SYNTHETIC_DEMO_CREDENTIAL_12_LIMA4D3C2B1";
const demoApiKey13 = "SYNTHETIC_DEMO_CREDENTIAL_13_MIKE3C2B1A0";
const demoSecret14 = "SYNTHETIC_DEMO_CREDENTIAL_14_NOVEMBER2B1A09F";
const demoToken15 = "SYNTHETIC_DEMO_CREDENTIAL_15_OSCAR1A09F8E";
const demoApiKey16 = "SYNTHETIC_DEMO_CREDENTIAL_16_PAPA09F8E7D";
const demoSecret17 = "SYNTHETIC_DEMO_CREDENTIAL_17_QUEBECF8E7D6C";
