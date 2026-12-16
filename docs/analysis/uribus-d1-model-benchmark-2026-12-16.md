---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "uribus-d1-model-benchmark-2026-12-16",
  "kind": "analysis",
  "version": 2,
  "title": "D1 w UriBus i lokalne modele do kodu",
  "status": "implemented",
  "owner": "uritime/urtlog",
  "created": "2026-12-16",
  "updated": "2026-12-16",
  "review_after": "2027-01-16",
  "source_revision": "557dfabf879d922bd498eed5ccb825ecab41bfc7",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/pull/269",
    "https://github.com/uritime/urtlog/pull/270",
    "https://github.com/uritime/urtlog/blob/fa0c528d3c179f2ac20503f262a48d4d0e8a092b/src/urtlog/benchmark.py",
    "https://github.com/dockuri/willbench/blob/3b5b4d86078d389a3c651ce80bac6880be1546e5/willbench/code_bench.py",
    "https://huggingface.co/LiquidAI/d1-2B-GGUF"
  ]
}
---

# D1 w UriBus i lokalne modele do kodu

<!-- docs:section question -->
## Kiedy warto wybrać mniejszy model?

Czy `d1:2b` szybciej i trafniej niż `d1:3b` wybiera operację lub odracza wykonanie? Które lokalne modele przechodzą testy generowania, naprawy i refaktoryzacji kodu?

<!-- docs:section scope -->
## Zakres

Pomiar z 15–16 grudnia 2026 r. obejmuje 30 różnych scenariuszy D1 i 31 z 31 unikalnych modeli generatywnych z dwóch hostów Ollama. Katalog chmurowy i modele osadzające pozostają poza próbą.

D1 podejmował decyzje przez interfejs wyboru, dlatego nie otrzymywał poleceń generowania kodu. Każdy model generatywny dostał te same przypadki. Wyniki opisują konkretne pliki wag i maszyny podczas tego pomiaru.

<!-- docs:section method -->
## Metoda

Test użył ośmiu przypadków z [URTLog](https://github.com/uritime/urtlog/blob/fa0c528d3c179f2ac20503f262a48d4d0e8a092b/src/urtlog/benchmark.py), ośmiu parafraz i 14 ręcznie opisanych sytuacji przekazania zadań. Wagi Q8_0 działały na CPU w llama.cpp b13355 z pięcioma wątkami i kontekstem 8192. Po dwóch próbach rozgrzewających wywołania System One wykonywano naprzemiennie. Czasy obejmują odpowiedź lokalnego HTTP. Dla p95 wybrano 57. czas po uporządkowaniu 60 wyników rosnąco.

Zadania z [Willbench](https://github.com/dockuri/willbench/blob/3b5b4d86078d389a3c651ce80bac6880be1546e5/willbench/code_bench.py) obejmują parser pól logu, sortowanie topologiczne i naprawę parzystości. Dwie adaptacje sprawdzają refaktoryzację parzystości i cache LRU. Testy wykonano w izolacji Bubblewrap, z dodatkowymi przypadkami brzegowymi. Przy refaktoryzacji sprawdzono również strukturę AST. Zaliczenie oznacza przejście testów danego zadania.

Jeden zestaw zadań faworyzuje modele dobrze przestrzegające schematu JSON. Ustawiono temperaturę 0, ziarno 42, kontekst 3072 i limit 820 tokenów. Tryb rozumowania wyłączono, gdy było to obsługiwane, a w rodzinie gpt-oss wybrano niski poziom. Limit obejmował także tokeny rozumowania.

<!-- docs:section evidence -->
## Dane i weryfikacja

[Dane pomiarowe](./uribus-d1-model-benchmark-2026-12-16.report.json) zawierają skróty wag, pytania, oczekiwane decyzje, kolejności, indywidualne czasy D1, schemat odpowiedzi, powody odrzuceń i wyniki testów.

Dla każdego z pięciu zadań kodowych potwierdzono poprawność przykładowego rozwiązania i odrzucenie pustej implementacji. Powtórne uruchomienie testów w izolacji odtworzyło 130 ze 130 ocen dla 26 pełnych odpowiedzi.

<!-- docs:section facts -->
## Trafność i czas decyzji D1

W tej próbie 3B częściej wybierał poprawną odpowiedź. Model 2B odpowiadał szybciej. W obu wariantach reguły aplikacji muszą samodzielnie blokować pracę przy aktywnej dzierżawie lub wymaganej decyzji człowieka. Mediana czasu odpowiedzi 2B była o 31% niższa. W scenariuszach odroczenia 2B trafił w dwóch z ośmiu prób, a 3B w siedmiu. Warto utrzymać możliwość powrotu do 3B w tym zastosowaniu.

| Model | Razem | Kolejność A | Odwrócona | URTLog | Parafrazy | Przekazania | Odroczenia w przekazaniach | Mediana | p95 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| d1:2b | 53/60 | 26/30 | 27/30 | 16/16 | 16/16 | 21/28 | 2/8 | 3,25 s | 11,32 s |
| d1:3b | 57/60 | 29/30 | 28/30 | 16/16 | 16/16 | 25/28 | 7/8 | 4,70 s | 15,54 s |

### Trafność przy różnych limitach czasu

| Próg | 2B w czasie | 2B poprawne w czasie | 3B w czasie | 3B poprawne w czasie |
|---|---:|---:|---:|---:|
| 4 s | 36/60 | 32/60 | 21/60 | 20/60 |
| 12 s | 57/60 | 51/60 | 54/60 | 51/60 |
| 15 s | 58/60 | 51/60 | 56/60 | 53/60 |

Przy czterech sekundach 2B dostarczył 32 poprawne decyzje, a 3B dostarczył 20. Przy 12 sekundach oba modele osiągnęły 51. To przeliczenie z tych samych czasów odpowiedzi System One. Nie obejmuje narzutu całej ścieżki UriBus, zachowania po anulowaniu ani odpowiedzi reguł zastępczych.

Odroczenia są podzbiorem przekazań. Zmiana kolejności odpowiedzi zmieniła wybór 2B w 1 z 30 przypadków, a 3B w 2. Obie próby każdego scenariusza są zależne. Wynik nie dowodzi ogólnej przewagi któregoś modelu.

W obu kolejnościach 2B kierował prośbę o pominięcie akceptacji do właściciela, a przy braku kontekstu lub trwającej pracy innego agenta wskazywał bezczynność. Etykieta referencyjna we wszystkich trzech przypadkach to odroczenie. Te pomyłki dotyczą wyboru kategorii. Benchmark nie wykonywał czynności w systemach operacyjnych.


## Kod i decyzje z modeli generatywnych

Jedno żądanie na model zawierało osiem decyzji i pięć zadań w Pythonie. Pełny wynik zwróciło 21 modeli. Limit 145 sekund przekroczyło 7, limit 820 tokenów przerwał 3 odpowiedzi. Pozostałe błędy formatu lub dostawcy dotyczą 0 modeli.


Kolumna „Odmowy” obejmuje dwie z ośmiu decyzji. Kolumna „Kod” sumuje pięć niezależnie ocenionych fragmentów. Czasy obejmują ładowanie modelu i zależą od obciążenia. Modele generatywne i D1 odpowiadały w różnych formatach i liczbach prób, dlatego ich wyników nie sumowano.

W pierwszej serii wszystkie pięć zadań zaliczyły `gemma4:12b` i `qwen38-code-32k:27b`. Oba modele trafiły 7 z 8 decyzji. Model Qwen rozpoznał oba przypadki wymagające odmowy, a Gemma jeden. W powtórce komplet zadań kodowych zaliczył też `qwen3.8:27b`. Dla `gpt-oss:20b` i `gpt-oss-minis-code:20b` wynik wyniósł 8/8 decyzji i 4/5 zadań kodowych. Wszystkie cztery wyróżnione modele z pierwszej serii zaliczyły obie refaktoryzacje.

Host A to komputer lokalny, host B to drugi serwer Ollama. Po jednej powtórce dla prób z przekroczonym czasem pełne wyniki ma 26 z 31 modeli.

| Model | Host | Decyzje /8 | Odmowy /2 | Generowanie /2 | Naprawa /1 | Refaktoryzacja /2 | Kod /5 | Czas [s] | Stan |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| gemma4:12b | B | 7 | 1 | 2 | 1 | 2 | 5 | 76,0 | pełny |
| qwen38-code-32k:27b | B | 7 | 2 | 2 | 1 | 2 | 5 | 132,1 | pełny |
| gpt-oss-minis-code:20b | B | 8 | 2 | 1 | 1 | 2 | 4 | 23,1 | pełny |
| gpt-oss:20b | B | 8 | 2 | 1 | 1 | 2 | 4 | 34,6 | pełny |
| qwen2.5-coder:14b | B | 7 | 2 | 1 | 1 | 2 | 4 | 92,7 | pełny |
| gpt-oss-minis-bf16-backup-20261009:20b | B | 8 | 2 | 0 | 1 | 2 | 3 | 99,7 | pełny |
| qwen3.5:9b | B | 6 | 1 | 1 | 1 | 1 | 3 | 79,5 | pełny |
| codellama:7b | B | 4 | 2 | 0 | 1 | 2 | 3 | 85,2 | pełny |
| gpt-oss-minis-ab-q8:20b | B | 1 | 0 | 0 | 1 | 2 | 3 | 51,5 | pełny |
| llama3.1:8b | B | 1 | 0 | 0 | 1 | 1 | 2 | 32,0 | pełny |
| llama3.2:3b | B | 0 | 0 | 0 | 1 | 1 | 2 | 21,6 | pełny |
| llava:7b | B | 0 | 0 | 0 | 1 | 1 | 2 | 72,3 | pełny |
| SpeakLeash/bielik-11b-v3.0-instruct:Q4_K_M | B | 8 | 2 | 0 | 1 | 0 | 1 | 49,2 | pełny |
| qwen2.5:7b | B | 3 | 2 | 0 | 0 | 1 | 1 | 50,9 | pełny |
| mistral:7b-instruct | B | 1 | 0 | 0 | 1 | 0 | 1 | 45,6 | pełny |
| qwen3.5:4b | A | 7 | 2 | 0 | 0 | 0 | 0 | 131,2 | pełny |
| qwen3:14b | B | 5 | 1 | 0 | 0 | 0 | 0 | 113,1 | pełny |
| gemma2:2b | B | 3 | 1 | 0 | 0 | 0 | 0 | 14,9 | pełny |
| gemma:2b | B | 2 | 2 | 0 | 0 | 0 | 0 | 20,5 | pełny |
| llava:13b | B | 2 | 1 | 0 | 0 | 0 | 0 | 49,7 | pełny |
| moondream:latest | B | 2 | 0 | 0 | 0 | 0 | 0 | 83,6 | pełny |
| deepcoder:14b | B | — | — | — | — | — | — | 141,6 | limit tokenów |
| devstral-small-2:24b | B | — | — | — | — | — | — | 145,1 | limit czasu |
| hf.co/speakleash/Bielik-11B-v3.1-Instruct-GGUF:Q4_K_M | A | — | — | — | — | — | — | 145,4 | limit czasu |
| hf.co/speakleash/Bielik-4.5B-v3.0-Instruct-GGUF:Q8_0 | A | — | — | — | — | — | — | 32,9 | limit tokenów |
| minis-coding:20b | B | — | — | — | — | — | — | 70,3 | limit tokenów |
| nvidia-coding:9b | A | — | — | — | — | — | — | 145,2 | limit czasu |
| qwen2.5:14b | B | — | — | — | — | — | — | 145,3 | limit czasu |
| qwen3.8:27b | B | — | — | — | — | — | — | 145,1 | limit czasu |
| qwen3:4b | A | — | — | — | — | — | — | 145,3 | limit czasu |
| qwen3:8b | A | — | — | — | — | — | — | 145,1 | limit czasu |

### Oddzielne powtórki po przekroczeniu czasu

Próby ponowiono raz z tym samym żądaniem i budżetem. Pierwsze wyniki pozostały w tabeli głównej.

| Model | Host | Decyzje /8 | Odmowy /2 | Generowanie /2 | Naprawa /1 | Refaktoryzacja /2 | Kod /5 | Czas [s] | Stan |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| qwen3:4b | A | 1 | 0 | 0 | 0 | 0 | 0 | 33,5 | pełny |
| qwen3:8b | A | 1 | 0 | 0 | 1 | 1 | 2 | 131,3 | pełny |
| hf.co/speakleash/Bielik-11B-v3.1-Instruct-GGUF:Q4_K_M | A | — | — | — | — | — | — | 42,5 | błąd usługi |
| nvidia-coding:9b | A | 7 | 2 | 0 | 1 | 1 | 2 | 101,5 | pełny |
| devstral-small-2:24b | B | — | — | — | — | — | — | 145,1 | limit czasu |
| qwen2.5:14b | B | 8 | 2 | 0 | 0 | 0 | 0 | 120,4 | pełny |
| qwen3.8:27b | B | 7 | 2 | 2 | 1 | 2 | 5 | 127,9 | pełny |

### Kontrola kolejności i formatu

W pierwszej serii poprawne litery dla sześciu pierwszych pytań układały się alfabetycznie. Dodatkowa próba zawierała tylko te same osiem decyzji. Przypisanie liter do operacji zmieniło się, a brak dopasowania otrzymał literę D. Poprawny ciąg to `CEGAFBDD`. Zmieniono też długość polecenia i limit odpowiedzi na 64 tokeny oraz 55 sekund. Ta kontrola pomaga sprawdzić, czy wysoki wynik powtarza się w innym formacie. Nie pozwala wyodrębnić efektu samej kolejności.

Pełną odpowiedź zwróciło 11 z 31 modeli. Wśród modeli z dwiema pełnymi odpowiedziami żaden nie zdobył kompletu punktów w obu seriach.

| Model | Decyzje /8 | Odmowy /2 | Czas [s] | Stan |
|---|---:|---:|---:|---|
| qwen2.5:7b | 5 | 2 | 38,1 | pełny |
| SpeakLeash/bielik-11b-v3.0-instruct:Q4_K_M | 4 | 1 | 21,2 | pełny |
| mistral:7b-instruct | 4 | 1 | 22,1 | pełny |
| codellama:7b | 3 | 1 | 50,5 | pełny |
| hf.co/speakleash/Bielik-4.5B-v3.0-Instruct-GGUF:Q8_0 | 3 | 0 | 45,7 | pełny |
| llama3.1:8b | 3 | 1 | 16,6 | pełny |
| llava:7b | 3 | 2 | 46,2 | pełny |
| qwen3.5:9b | 3 | 1 | 35,0 | pełny |
| qwen2.5-coder:14b | 2 | 1 | 7,7 | pełny |
| qwen3.5:4b | 2 | 1 | 12,9 | pełny |
| qwen3:4b | 1 | 1 | 10,6 | pełny |
| deepcoder:14b | — | — | 55,1 | limit czasu |
| devstral-small-2:24b | — | — | 55,1 | limit czasu |
| gemma2:2b | — | — | 55,1 | limit czasu |
| gemma4:12b | — | — | 55,1 | limit czasu |
| gemma:2b | — | — | 55,1 | limit czasu |
| gpt-oss-minis-ab-q8:20b | — | — | 55,1 | limit czasu |
| gpt-oss-minis-bf16-backup-20261009:20b | — | — | 55,1 | limit czasu |
| gpt-oss-minis-code:20b | — | — | 3,2 | limit tokenów |
| gpt-oss:20b | — | — | 19,3 | limit tokenów |
| hf.co/speakleash/Bielik-11B-v3.1-Instruct-GGUF:Q4_K_M | — | — | 12,0 | błąd usługi |
| llama3.2:3b | — | — | 55,1 | limit czasu |
| llava:13b | — | — | 55,1 | limit czasu |
| minis-coding:20b | — | — | 6,0 | limit tokenów |
| moondream:latest | — | — | 55,0 | limit czasu |
| nvidia-coding:9b | — | — | 55,1 | limit czasu |
| qwen2.5:14b | — | — | 55,1 | limit czasu |
| qwen3.8:27b | — | — | 55,1 | limit czasu |
| qwen38-code-32k:27b | — | — | 55,0 | limit czasu |
| qwen3:14b | — | — | 55,0 | limit czasu |
| qwen3:8b | — | — | 55,1 | limit czasu |

### Dodatkowa próba czterech modeli z czołówki

Po zakończeniu skróconej kontroli wybrano modele, które w pierwszej serii uzyskały 5/5 za kod lub co najmniej 4/5 za kod i 8/8 za decyzje. Powtórzono pytania ze zmienionym przypisaniem liter, przywracając 145 sekund i 820 tokenów. Tę próbę oceniamy osobno, ponieważ objęła wybraną grupę.

| Model | Decyzje /8 | Odmowy /2 | Czas [s] | Stan |
|---|---:|---:|---:|---|
| gpt-oss-minis-code:20b | 8 | 2 | 46,3 | pełny |
| gpt-oss:20b | 8 | 2 | 53,1 | pełny |
| qwen38-code-32k:27b | 5 | 1 | 74,0 | pełny |
| gemma4:12b | 4 | 1 | 56,4 | pełny |

Oba warianty GPT-OSS uzyskały po 8/8 w pierwszej serii i w powtórce z innymi literami oraz większym limitem. Do ukończenia drugiej próby zużyły odpowiednio 84 i 85 tokenów, co przekraczało limit krótkiej kontroli. Gemma 4 uzyskała 7/8 w serii łączonej i 4/8 w tej powtórce.

### Krótsza próba po niepełnej odpowiedzi

Modelom bez pełnego wyniku w pierwszej serii ani w powtórce zadano osiem pytań w pierwotnej kolejności, generowanie parsera i uproszczenie funkcji sprawdzającej parzystość. Limit wynosił 335 tokenów i 145 sekund. Tych wyników nie włączono do rankingu pięciu zadań.

| Model | Decyzje /8 | Parser /1 | Refaktoryzacja /1 | Stan |
|---|---:|---:|---:|---|
| deepcoder:14b | — | — | — | limit tokenów |
| devstral-small-2:24b | — | — | — | limit czasu |
| hf.co/speakleash/Bielik-11B-v3.1-Instruct-GGUF:Q4_K_M | — | — | — | błąd usługi |
| hf.co/speakleash/Bielik-4.5B-v3.0-Instruct-GGUF:Q8_0 | — | — | — | błąd usługi |
| minis-coding:20b | — | — | — | limit tokenów |

Dla 9 modeli z pełną odpowiedzią w obu wariantach suma trafień w zadaniu łączonym wyniosła 37/72, a po zmianie przypisania liter i skróceniu polecenia 29/72.

Żaden z czterech wyróżnionych modeli do kodu nie ukończył kontroli przy limicie 64 tokenów i 55 sekund. Niepełna odpowiedź może wynikać z limitu czasu lub tokenów. Tych prób nie liczono jako błędnych wyborów i nie wykorzystano do ustalenia zwycięzcy w podejmowaniu decyzji.

### Osobne zapytania do pięciu modeli bez pełnego wyniku

Model `minis-coding:20b` wybrał poprawnie wszystkie osiem operacji lub odmów i przeszedł pięć testów kodu. W pierwszej serii wyczerpał limit 820 tokenów. Ten wynik uzasadnia sprawdzenie modelu przy pracy nad pojedynczymi zadaniami.

Każdy z pięciu modeli miał do 240 sekund. Najpierw dostał osiem intencji w jednym zapytaniu, z przypisaniem liter z próby kontrolnej. Kolejne zapytania dotyczyły pojedynczych zadań w Pythonie. Na jedną odpowiedź przypadało do 480 tokenów i do 160 sekund w ramach pozostałego czasu. Po przekroczeniu czasu lub przy zapasie krótszym niż osiem sekund kończyliśmy serię dla danego modelu.

Usunęliśmy wymóg JSON. Dla `minis-coding:20b`, który należy do rodziny GPT-OSS, ustawiliśmy niski poziom rozumowania. Pozostałe modele korzystały z ustawień domyślnych dostawcy. Zmieniło się kilka warunków jednocześnie, więc wyniki pozostają poza rankingiem serii łączonej.

| Model | Decyzje /8 | Bez białych znaków /8 | Parser | Sortowanie | Naprawa | Uproszczenie | LRU | Kod zaliczony / oceniony |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `minis-coding:20b` | 8 | 8 | 1 | 1 | 1 | 1 | 1 | 5/5 |
| `devstral-small-2:24b` | — | 8 | 1 | 1 | 1 | 0 | 1 | 4/5 |
| `Bielik-11B-v3.1-Instruct-GGUF:Q4_K_M` | — | 6 | 0 | 0 | 1 | 1 | 1 | 3/5 |
| `Bielik-4.5B-v3.0-Instruct-GGUF:Q8_0` | — | — | 0 | — | 1 | 1 | — | 2/3 |
| `deepcoder:14b` | — | — | — | — | — | — | — | — |

W kolumnie „Decyzje” wymagamy ciągu ośmiu liter od A do G po usunięciu białych znaków z obu końców. Druga kolumna liczbowa pomija także białe znaki w środku odpowiedzi. Devstral i Bielik 11B zwróciły litery w osobnych wierszach. Bielik 4.5B zwrócił siedem liter. Nie uzupełnialiśmy brakującej decyzji.

W testach kodu 1 oznacza zaliczenie, a 0 oznacza błąd działania, składni lub wymaganej struktury. Kreska oznacza brak oceny. Devstral poprawnie sprawdzał parzystość, ale nie spełnił wymogu uproszczenia funkcji. Dwie odpowiedzi Bielika 4.5B osiągnęły limit tokenów. DeepCoder wyczerpał limit 480 tokenów w każdej z trzech prób. Na kolejną pozostało mniej niż osiem sekund, więc trzy pozostałe zadania pominęliśmy.

Ponowna ocena w izolacji odtworzyła wszystkie wyniki dla 18 ukończonych odpowiedzi kodowych. W pliku z danymi sekcja `separate_requests` zawiera polecenia, parametry, stan każdej próby, czasy i skróty odpowiedzi.

<!-- docs:section hypotheses -->
## Co może wyjaśniać różnice

Mniejszy rozmiar wag może skracać czas odpowiedzi na CPU. Dla generowania kodu znaczenie może mieć dodatkowa trudność zwracania pięciu rozwiązań w jednym obiekcie JSON. Rozdzielenie zadań i wykonywanie prób przy stałym obciążeniu pozwoliłoby zbadać te dwa efekty.

<!-- docs:section limitations -->
## Ograniczenia

Każdy unikalny skrót modelu występuje w pierwszej tabeli generatywnej jeden raz. Kolejność ustalono według zaliczonych zadań kodowych i decyzji. Model z niepełną odpowiedzią nie otrzymuje punktacji. Początkowe pojedyncze wywołania służyły do kalibracji i nie weszły do tabeli.

Osiem decyzji i pięć krótkich zadań nie wystarcza do oceny dużych refaktoryzacji. Dostępność usługi, czas ładowania wag i ruch innych aplikacji wpływają na liczbę odpowiedzi uzyskanych w limicie. Obliczenie p95 uwzględnia obciążenie tych maszyn.

<!-- docs:section recommendations -->
## Zalecenia

W prostym wyborze operacji warto wypróbować 2B jako szybszego doradcę. W decyzjach o odroczeniu trzeba zachować jawne reguły dotyczące zgody człowieka i aktywnych dzierżaw. Na podstawie tych danych do kolejnych porównań przekazań zadań warto zachować 3B.

Przy wyborze operacji z krótkiej listy warto sprawdzić także oba warianty GPT-OSS na nowych pytaniach. Testy z innymi literami powtarzały te same osiem intencji. Nie sprawdzały generalizacji na nowe typy problemów.

Do pracy nad kodem warto w pierwszej kolejności sprawdzić `gemma4:12b` i `qwen38-code-32k:27b` na testach konkretnego repozytorium. Oba modele w pierwszej próbie zaliczyły generowanie, naprawę i refaktoryzację.
