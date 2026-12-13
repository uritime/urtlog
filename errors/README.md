# Error Catalog — `uritime/urtlog`

This catalog provides the `wellmanifest/logs` entry point (`errors/README.md`) and indexes the operational error runbooks maintained in [`../error/`](../error/README.md).

| Code | Title | Runbook |
|---|---|---|
| `URTLOG-PAYLOAD-413` | Payload exceeds 64 KiB inline limit (`PayloadTooLargeError`) | [../error/README.md](../error/README.md#urtlog-payload-413--przekroczony-limit-payloadu-64-kib-payloadtoolargeerror) |
| `URTLOG-ACL-DENIED` | ACL policy refusal or filter leak detected (`AccessDeniedError`) | [../error/README.md](../error/README.md#urtlog-acl-denied--odmowa-dost%C4%99pu-lub-wykrycie-przecieku-filtra-accessdeniederror) |
| `URTLOG-CHAIN-BROKEN` | Broken SHA-256 hash chain or event journal mismatch | [../error/README.md](../error/README.md#urtlog-chain-broken--przerwana-ci%C4%85g%C5%82o%C5%9B%C4%87-%C5%82a%C5%84cucha-hash-lub-dziennika-zdarze%C5%84) |
| `URTLOG-CHAIN-RECORD-MISSING` | Hash-chain link without record or archive entry | [../error/URTLOG-CHAIN-RECORD-MISSING.md](../error/URTLOG-CHAIN-RECORD-MISSING.md) |
| `URTLOG-CONTRACT-SKEW` | Contract version skew or unavailable `D1` advisor gateway | [../error/README.md](../error/README.md#urtlog-contract-skew--urtlog-d1-gateway--rozjazd-wersji-kontraktu-lub-niedost%C4%99pny-doradca-d1) |
