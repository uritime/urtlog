---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "pilot-2n-node2-connectivity",
  "kind": "analysis",
  "version": 1,
  "title": "Readback łączności węzła heyasa-mini-pc dla pilotażu pilot-2n (PLF-44697)",
  "status": "draft",
  "owner": "uritime/urtlog",
  "scope": "repository",
  "created": "2027-01-01",
  "updated": "2027-01-01",
  "review_after": "2027-02-01",
  "source_revision": "3e4f11ba38341eb6ac3466de12d3537b55e708d6",
  "affected_repositories": [
    "uritime/urtlog",
    "uritime/urireactor",
    "heyasa/heyasa"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/issues/369",
    "https://github.com/heyasa/heyasa/blob/main/heyasa/mesh_voice_ops.py",
    "https://github.com/heyasa/heyasa/blob/main/tests/test_use_discovery.py"
  ]
}
---

# Analiza: Readback łączności węzła `heyasa-mini-pc` dla pilotażu `pilot-2n` (`PLF-44697`)

<!-- docs:section question -->
## Pytanie

Dlaczego usługa odwrotnego tunelu SSH `heyasa-mini-pc-urtlog-tunnel.service` na hoście `nvidia` nie utrzymuje połączenia z węzłem `heyasa-mini-pc` (pętla restartów `exit 255/EXCEPTION`) oraz skąd bierze się rozbieżność adresów `192.168.188.69` i `192.168.188.70`?

<!-- docs:section scope -->
## Zakres

Wyłącznie pasywny odczyt lokalnego stanu na hoście `nvidia` z dnia `2027-01-01` (bez połączeń SSH, bez `ping`, bez zmian w `~/.ssh/config`, `route.json`, `mesh-peer-observation.json`, ani w jednostkach `systemd`). Żadne sekrety, klucze prywatne, tokeny, `deviceId` ani `certSha256` nie są zapisywane w tym raporcie.

Powiązany ticket: `PLF-44697` (`PILOT-2N-01`, [uritime/urtlog#369](https://github.com/uritime/urtlog/issues/369)).

<!-- docs:section method -->
## Metoda

Odczytano wyłącznie lokalne źródła stanu:
- definicję, drop-iny, status i dziennik `heyasa-mini-pc-urtlog-tunnel.service` (`systemctl --user`, `journalctl --user`);
- wpis `Host heyasa-mesh-peer` z `~/.ssh/config`;
- kod `/home/tom/.local/libexec/heyasa-enrolled-ssh.py` oraz niesekretne pola `/home/tom/.config/heyasa-lab/production-20261116/route.json`, `mesh-peer-observation.json` i `mesh-registration-check.json`;
- jednostkę `heyasa-willman-peer-ip-sync.path` / `.service` oraz dostępność `heyasa-mesh-register.service`;
- lokalny rejestr pętli zwrotnej `http://127.0.0.1:8805/api/envs` (tylko `id`, `name`, `status`, `addr`);
- tablicę tras i sąsiadów ARP (`ip route get 192.168.188.69`, `ip neigh show 192.168.188.69 192.168.188.70`);
- odniesienia do aliasów `heyasa-mesh-peer`, `.69` i `.70` w repozytorium `heyasa/heyasa` (`heyasa/mesh_voice_ops.py`, `tests/test_use_discovery.py`).

<!-- docs:section evidence -->
## Dowody

| Źródło lokalne | Zaobserwowany stan (`2027-01-01 ~22:39–23:09 CET`) |
|---|---|
| `heyasa-mini-pc-urtlog-tunnel.service` | `Active: activating (auto-restart)`, `code=exited, status=255/EXCEPTION`, `restart counter = 133` (`22:39:10 CET`) → `138` (`23:04:28 CET`). Opis: `Reverse SSH tunnel exposing uritime-urtlog-api (18799) to WillmOS .70 loopback`. |
| Drop-iny `hostguard` | `90-hostguard-restart-backoff.conf` (`StartLimitIntervalSec=0`, `RestartSec=60s`) oraz `95-hostguard-backoff-cap.conf` (`RestartSec=300s`). |
| `journalctl` tunelu | `22:39:13 CET`: `socat[444942] E TCP4:192.168.188.69:22: No route to host` i `Connection closed by UNKNOWN port 65535`. |
| `~/.ssh/config` (`Host heyasa-mesh-peer`) | Alias SSH (nie nazwa DNS) z `HostKeyAlias heyasa-4f8e903d48444eb737d06d7a`, `StrictHostKeyChecking yes`, `UpdateHostKeys no`, `BatchMode yes`, `ProxyCommand /usr/bin/python3 -I /home/tom/.local/libexec/heyasa-enrolled-ssh.py /home/tom/.config/heyasa-lab/production-20261116/route.json %p`. |
| `route.json` (pola niesekretne) | Nie wpisuje na sztywno `.69` ani `.70`; wskazuje `registeredName: "heyasa-mini-pc"`, `peerAlias: "heyasa-mesh-peer"`, `sshPort: 22`, `retrySeconds: 60`, `probeTimeout: 4`, `socketRelay: "/usr/bin/socat"`, `observation: ".../mesh-peer-observation.json"`, `registrationUnit: "heyasa-mesh-register.service"`, `registrationReceipt: ".../mesh-registration-check.json"`. |
| `mesh-peer-observation.json` | Tryb `0600`, wiek `~1 311 569 s` (~`15,2` dnia — daleko poza TTL `retrySeconds * 3 = 180 s`); `address: "192.168.188.69"`, `interface: "enp90s0"`. `deviceId` i `certSha256` zredagowane. |
| `mesh-registration-check.json` | Tryb `0600`, wiek `~1 311 816 s` (~`15,2` dnia); `subject.device: "heyasa-4f8e903d48444eb737d06d7a"`, `subject.address: "192.168.188.69"`, `subject.hub: "http://127.0.0.1:8805"`. |
| `http://127.0.0.1:8805/api/envs` | `nheyasa-m` (`name: "heyasa-mini-pc"`): `status: "online"`, `addr: "http://192.168.188.69:8797"`. Wpis `willmos-70`: `status: "offline"`, `addr: "192.168.188.69:22"`. |
| `heyasa-willman-peer-ip-sync.path` / `.service` | Obserwuje `PathChanged=.../mesh-peer-observation.json`; `journalctl` dla `.service` zawiera `-- No entries --`. |
| `heyasa-mesh-register.service` | `Unit heyasa-mesh-register.service could not be found.` |
| `ip route get 192.168.188.69` / `ip neigh show` | Trasa przez `enp90s0 src 192.168.188.212`; brak wpisów ARP dla `192.168.188.69` oraz `192.168.188.70`. |
| `heyasa/heyasa` | `heyasa/mesh_voice_ops.py` mapuje `"willmos"` na aliasy zawierające jednocześnie `"willmos-70"`, `"willmos.70"`, `"willmos.69"`, `"heyasa-mesh-peer"`, `".70"`, `".69"`; `tests/test_use_discovery.py` używa historycznego przykładu `HostName 192.168.188.70`. |

<!-- docs:section facts -->
## Fakty

1. `heyasa-mesh-peer` nie jest nazwą DNS — jest aliasem SSH kierowanym przez `ProxyCommand` (`heyasa-enrolled-ssh.py`).
2. `heyasa-enrolled-ssh.py` najpierw sprawdza ważność `mesh-peer-observation.json` (TTL `retrySeconds * 3 = 180 s`, zgodność `certSha256` i `deviceId`). Gdy plik jest przeterminowany, odpytuje lokalny `meshHub` (`http://127.0.0.1:8805/api/envs`) dla `id == config["meshNodeId"]` ze `status == "online"` i łączy `socat` na `<addr.hostname>:22`.
3. Ponieważ zarówno przeterminowana obserwacja `mesh-peer-observation.json` (`~15,2` dnia), jak i bieżący wpis `nheyasa-m` w lokalnym `meshHub` wskazują `192.168.188.69`, `socat` próbuje łączyć się z `192.168.188.69:22` mimo że opis usługi `systemd` nadal wymienia historyczny adres `.70`.
4. `heyasa-mesh-register.service` wskazany przez `route.json` nie istnieje w `systemd --user`, a `heyasa-willman-peer-ip-sync.service` nie ma żadnych przebiegów, ponieważ plik `mesh-peer-observation.json` nie zmieniał się od `~15,2` dnia.
5. Usługa tunelu jest ograniczona drop-inem `hostguard` do `RestartSec=300s`, ale pozostaje w pętli `activating (auto-restart)` (`exit 255`, licznik restartów `138` o `23:04:28 CET`).

<!-- docs:section hypotheses -->
## Hipotezy

1. Węzeł `heyasa-mini-pc` zmienił adres DHCP (albo jest wyłączony / odłączony od `enp90s0`), a brak jednostki `heyasa-mesh-register.service` i nieodświeżany `mesh-peer-observation.json` uniemożliwiają aktualizację adresu w `meshHub` i wyzwalanie `heyasa-willman-peer-ip-sync.service`.
2. Wpis `nheyasa-m` (`status: "online"`, `http://192.168.188.69:8797`) w `http://127.0.0.1:8805/api/envs` prawdopodobnie odzwierciedla nieaktualny stan rejestracji (stąd `socat` kończy się błędem `No route to host`, mimo że `meshHub` raportuje `online`).

<!-- docs:section limitations -->
## Ograniczenia

- Nie wykonywano żadnych połączeń sieciowych z `192.168.188.69` ani `192.168.188.70` (brak weryfikacji warstwy fizycznej lub zdalnego `sshd`).
- Nie sprawdzano konfiguracji poza profilem użytkownika `tom` na hoście `nvidia` ani potencjalnych jednostek systemowych lub skryptów na `heyasa-mini-pc`.
- Ten raport jest wyłącznie odczytem diagnostycznym (`authority: false`); nie autoryzuje modyfikacji `route.json`, `~/.ssh/config`, `mesh-peer-observation.json` ani uruchomienia `PILOT-2N-05`.
- Bramki pozostają bez zmian: `production_gate: HOLD`, `wellmanifest_conformance: INCOMPLETE`, `distributed_services: UNKNOWN`.
- Istniejące wcześniej w repozytorium ostrzeżenie `DOCS_ADOPTION` (brak `.governance/docs.json`) wykracza poza zakres tego ticketu.

<!-- docs:section recommendations -->
## Rekomendacje

**Jedyny warunek wstępny odblokowujący `PILOT-2N-05` (`PLF-44701`, bramka `h3`):**
właściciel musi potwierdzić fizyczną dostępność węzła `heyasa-mini-pc` oraz przywrócić świeży mechanizm obserwacji/rejestracji peera tak, aby `mesh-peer-observation.json` (wiek `<= 180 s`), wpis `nheyasa-m` w `http://127.0.0.1:8805/api/envs` oraz docelowy stan `heyasa-mini-pc-urtlog-tunnel.service` (`active`) odzwierciedlały aktualny, zatwierdzony adres węzła (uzgadniając opis usługi `.70` z rzeczywistym adresem zamiast ręcznego obchodzenia `heyasa-enrolled-ssh.py`).
