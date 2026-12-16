---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "rtx4060-code-quantization-2026-12-16",
  "kind": "analysis",
  "version": 1,
  "title": "Modele do kodu na RTX 4060 z 8 GB VRAM",
  "status": "implemented",
  "owner": "uritime/urtlog",
  "created": "2026-12-16",
  "updated": "2026-12-16",
  "review_after": "2027-01-16",
  "source_revision": "4d9f986530a66e5f1d8895948c33ac108a4c32c1",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/blob/4d9f986530a66e5f1d8895948c33ac108a4c32c1/docs/analysis/uribus-d1-model-benchmark-2026-12-16.report.json",
    "https://github.com/dockuri/willbench/blob/3b5b4d86078d389a3c651ce80bac6880be1546e5/willbench/code_bench.py",
    "https://huggingface.co/unsloth/Qwen3.5-9B-GGUF/tree/3885219b6810b007914f3a7950a8d1b469d598a5",
    "https://huggingface.co/unsloth/gemma-4-12b-it-GGUF/tree/fc034cfff751157913579611efad8462ac1be606"
  ]
}
---

# Modele do kodu na RTX 4060 z 8 GB VRAM

<!-- docs:section question -->
## Czy warto zastąpić Qwen3.5 4B?

Do codziennej pracy na tej karcie wybrałbym Qwen3.5 4B Q4_K_M. W dziesięciu osobnych zadaniach zdobył 7 punktów. Gemma 4 12B Q3_K_M zdobyła 8 i jako jedyna zaliczyła całą pierwszą piątkę, ale wymagała dużo więcej pamięci. Wszystkie cztery refaktoryzacje zaliczyły oba te modele i oba warianty Qwen 9B.

<!-- docs:section scope -->
## Zakres

Porównaliśmy tekstowe wagi używanego na hoście modelu `qwen3.5:4b` oraz po dwa warianty Qwen3.5 9B i Gemma 4 12B IT z repozytoriów Unsloth. Test dotyczy jednej karty GeForce RTX 4060, jednego użytkownika i jednego żądania naraz. Host używał D1 2B na CPU. Konfiguracje OQLLM i Validatora pozostały bez zmian.

[Pierwsze porównanie 31 modeli](uribus-d1-model-benchmark-2026-12-16.md) obejmowało także `gemma4:12b` oraz `qwen38-code-32k:27b` na innym hoście. Wyników tamtych plików i środowiska nie przenosimy na lokalne warianty GGUF. Modelu 27B nie uruchamialiśmy w tym teście.

<!-- docs:section method -->
## Jak mierzyliśmy

1. **Zbiorczy JSON** obejmował pięć fragmentów kodu i osiem decyzji w jednej odpowiedzi zgodnej ze schematem. Zachowaliśmy pierwotne polecenie i limit 820 tokenów. Liczymy wyłącznie pięć zadań kodowych. Niekompletny JSON oznacza brak zaliczeń w tym formacie.
2. **Pierwsza piątka** powtarzała pięć osobnych poleceń z poprzedniego badania w kontekście 3072 tokenów. Limit każdej odpowiedzi wynosił 480 tokenów.
3. **Druga piątka** obejmowała pięć nowych zadań syntetycznych związanych z obsługą repozytoriów, w kontekście 8192 i przy tym samym limicie odpowiedzi. Ostatnie polecenie zawierało 330 wierszy logu między dwiema częściami wymagań.
4. **Powtórka** dotyczyła wyłącznie odpowiedzi przerwanych limitem tokenów. Serwer dostał te same polecenia w kontekście 8192 z limitem 1440 tokenów. Wynik po powtórce zastępuje tylko ucięte odpowiedzi. Błędnych rozwiązań zakończonych normalnie nie poprawialiśmy.

Wszystkie modele obsługiwał lokalny `llama-server` b13356 z CUDA, jednym slotem, własnym szablonem rozmowy modelu i wyłączonym trybem rozumowania. Użyliśmy temperatury 0, ziarna 42, Flash Attention, pamięci KV w Q8_0 i automatycznego doboru warstw z celem pozostawienia 440 MiB. Każdy profil uruchamiał nowy serwer. Nie wczytywaliśmy modułu wizyjnego. Na czas prób zwalnialiśmy bezczynną pamięć podręczną 4B w Ollamie. Następne użycie mogło wymagać ponownego wczytania wag.

<!-- docs:section evidence -->
## Dane i weryfikacja

[Plik z wynikami](rtx4060-code-quantization-2026-12-16.report.json) zawiera wersje i SHA-256 wag, parametry serwera, polecenia, testy, skróty odpowiedzi, powody zatrzymania, czasy i pomiary pamięci. Zestawy wag pochodzą z [Qwen3.5 9B](https://huggingface.co/unsloth/Qwen3.5-9B-GGUF/tree/3885219b6810b007914f3a7950a8d1b469d598a5) i [Gemma 4 12B IT](https://huggingface.co/unsloth/gemma-4-12b-it-GGUF/tree/fc034cfff751157913579611efad8462ac1be606). Dla 4B podajemy osobno skrót manifestu Ollamy i użytej części tekstowej.

Punktację sprawdziliśmy ponownie z zapisanych odpowiedzi. [Willbench](https://github.com/dockuri/willbench/blob/3b5b4d86078d389a3c651ce80bac6880be1546e5/willbench/code_bench.py) uruchamiał wygenerowany kod w izolacji. Sprawdzaliśmy składnię, zachowanie oraz wybrane cechy struktury kodu przy refaktoryzacji. Każdy nowy test zaakceptował rozwiązanie wzorcowe i odrzucił pustą implementację. Odpowiedź przerwana limitem nie dostaje punktu nawet wtedy, gdy zawiera fragment działającej funkcji.

<!-- docs:section facts -->
## Wyniki kodowania

Wynik na 10 liczy każdą funkcję raz, wyłącznie z osobnych żądań. Kolumna „Ucięte” obejmuje te same dziesięć prób. Zbiorczy JSON jest oddzielnym pomiarem formatu.

| Model | JSON /5 | Pierwsza /5 | Druga /5 | Razem /10 | Ucięte | Po powtórce /10 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 4B Q4_K_M | 0 | 4 | 3 | 7 | 2 | 7 |
| Qwen3.5 9B Q3_K_M | 2 | 4 | 3 | 7 | 1 | 7 |
| Qwen3.5 9B Q4_K_S | 1 | 3 | 3 | 6 | 3 | 7 |
| Gemma 4 12B Q3_K_S | 0 | 2 | 2 | 4 | 6 | 4 |
| Gemma 4 12B Q3_K_M | 0 | 5 | 3 | 8 | 1 | 8 |

Qwen 4B uzyskał 0/5 w zbiorczym JSON-ie i 4/5 w osobnych żądaniach z pierwszej piątki. Nie zaliczył sortowania topologicznego. Gemma Q3_K_M rozwiązała to zadanie, co dało jej jeden punkt przewagi. W drugiej piątce oba modele zaliczyły naprawę filtra CI i obie refaktoryzacje. Żaden model nie przeszedł wszystkich testów identyfikatora zgłoszenia i żaden nie rozwiązał zadania z kolejką. Wyrażenie regularne Gemmy Q3_K_M dopuszczało cyfry spoza ASCII.

Dłuższa odpowiedź pozwoliła Qwenowi 9B Q4_K_S zaliczyć sortowanie topologiczne. Gemma Q3_K_M poprawiła wynik zbiorczego JSON-u z 0/5 do 4/5. Jej osobna powtórka zadania z kolejką przekroczyła 160 sekund. Serwer anulował żądanie bez odpowiedzi. Wynik pozostał niezaliczony.

### Rodzaj pracy

| Model | Generowanie /4 | Naprawa /2 | Refaktoryzacja /4 |
| --- | ---: | ---: | ---: |
| Qwen3.5 4B Q4_K_M | 1 | 2 | 4 |
| Qwen3.5 9B Q3_K_M | 1 | 2 | 4 |
| Qwen3.5 9B Q4_K_S | 0 | 2 | 4 |
| Gemma 4 12B Q3_K_S | 0 | 1 | 3 |
| Gemma 4 12B Q3_K_M | 2 | 2 | 4 |

### Które zadania przeszły testy

| Model | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 4B Q4_K_M | ✓ | ✓ | ✓ | ✓ | B | L | ✓ | ✓ | ✓ | L |
| Qwen3.5 9B Q3_K_M | ✓ | B | ✓ | ✓ | ✓ | B | ✓ | ✓ | ✓ | L |
| Qwen3.5 9B Q4_K_S | ✓ | B | ✓ | ✓ | L | L | ✓ | ✓ | ✓ | L |
| Gemma 4 12B Q3_K_S | ✓ | L | ✓ | L | L | L | L | ✓ | ✓ | L |
| Gemma 4 12B Q3_K_M | ✓ | ✓ | ✓ | ✓ | ✓ | B | ✓ | ✓ | ✓ | L |

Znak ✓ oznacza zaliczenie, B oznacza niezaliczony test wykonania, S błąd składni, A niespełniony warunek strukturalny, a L limit tokenów. Tabela pokazuje pierwsze odpowiedzi.

1. Uproszczenie funkcji sprawdzającej parzystość.
2. Parsowanie par klucz–wartość z cytowanymi spacjami.
3. Naprawa obliczania parzystości.
4. Refaktoryzacja pamięci LRU przy użyciu `OrderedDict`.
5. Sortowanie topologiczne z wykrywaniem cyklu.
6. Odczyt identyfikatora zgłoszenia i odrzucanie konfliktów.
7. Naprawa filtra ostatnich zakończonych przebiegów CI dłuższych niż 300 sekund.
8. Usuwanie duplikatów nazw z zachowaniem kolejności i pisowni.
9. Zastąpienie warunków wyboru modelu słownikiem.
10. Odtworzenie kolejki z nieuporządkowanych zdarzeń po pominięciu przykładowego logu.

## Pamięć GPU

Wielkości pamięci w tej tabeli podano w MiB. Kolumny 3k i 8k odpowiadają odpowiednio profilom 3072 i 8192 bez powtórek. „Proces” oznacza maksimum dla PID serwera. „Wolne” oznacza najmniejszą ilość wolnej pamięci całej karty przy jednoczesnej pracy pulpitu i usług.

| Model | Plik GGUF | Warstwy 3k | Warstwy 8k | Proces 3k | Proces 8k | Wolne 3k | Wolne 8k |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 4B Q4_K_M | 2525,9 | 33/33 | 33/33 | 2774 | 2878 | 3537 | 3375 |
| Qwen3.5 9B Q3_K_M | 4457,1 | 33/33 | 33/33 | 4292 | 4398 | 1775 | 1669 |
| Qwen3.5 9B Q4_K_S | 5144,2 | 33/33 | 33/33 | 4852 | 4956 | 988 | 673 |
| Gemma 4 12B Q3_K_S | 4897,1 | 49/49 | 49/49 | 5316 | 5360 | 901 | 736 |
| Gemma 4 12B Q3_K_M | 5430,1 | 49/49 | 47/49 | 5848 | 5702 | 109 | 289 |

Dla Gemmy Q3_K_M serwer zmieścił 49 z 49 warstw przy 3072 tokenach. Pozostało chwilami tylko 109 MiB wolnej pamięci. Przy 8192 serwer przydzielił dwie warstwy do CPU. Podczas dodatkowej powtórki na tej konfiguracji zapas spadł do 96 MiB. Pozostałe cztery warianty mieściły wszystkie warstwy na GPU w obu profilach.

Próbkowanie NVML co około 100 ms obejmowało wczytywanie i generowanie. Liczba warstw pochodzi z dziennika serwera. Przy wszystkich warstwach na GPU część danych, w tym tablica osadzeń, nadal może być odwzorowana w RAM. Rozmiar pliku GGUF nie uwzględnia buforów obliczeń ani stanu kontekstu. Zapas wolnej pamięci zmieniał się w trakcie pracy innych aplikacji.

### Dodatkowa próba przy większym zapasie pamięci

Gemma Q3_K_M powtórzyła wszystkie dziesięć osobnych zadań w kontekście 8192 z limitem 480 tokenów na odpowiedź. Ustawienie celu 1024 MiB wolnej pamięci (`-fitt 1024`) dało 39/49 warstw na GPU. Proces zajął maksymalnie 4828 MiB. Celem serwera było dopasowanie modelu do dostępnej pamięci podczas uruchomienia. Gdy inne procesy zajęły pamięć, wolny zapas na całej karcie spadł na krótko do 58 MiB.

Wynik pozostał na poziomie 5/5 i 3/5. Pierwszą piątkę model obsłużył w 192,2 s przy 5,3 tok./s. W drugiej piątce ostatnie żądanie z logiem przekroczyło 160 s i zakończyło się bez odpowiedzi. Czas i szybkość w danych tej piątki dotyczą tylko czterech otrzymanych odpowiedzi. W trakcie próby odnotowaliśmy wykorzystanie CPU na poziomie 99% i konkurencyjne użycie GPU. Zmieniło się też okno kontekstu dla pierwszej piątki. Nie można przypisać całego spowolnienia liczbie warstw na CPU.

## Szybkość w podstawowych profilach

| Model | Pierwsza tok./s | Druga tok./s | Pierwsza s | Druga s | Tokeny wejścia w zadaniu 10 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 4B Q4_K_M | 61,9 | 66,3 | 14,2 | 23,1 | 5474 |
| Qwen3.5 9B Q3_K_M | 49,3 | 48,5 | 17,2 | 26,8 | 5474 |
| Qwen3.5 9B Q4_K_S | 39,8 | 38,2 | 26,9 | 38,2 | 5474 |
| Gemma 4 12B Q3_K_S | 34,3 | 33,9 | 45,9 | 54,3 | 5479 |
| Gemma 4 12B Q3_K_M | 32,3 | 21,1 | 30,7 | 70,5 | 5479 |

Szybkość to liczba wygenerowanych tokenów podzielona przez sumę czasów dekodowania. Czas pięciu żądań obejmuje przetworzenie wejścia i odpowiedzi, w tym ucięte próby. Pomija start serwera, testy kodu, zbiorczy JSON i powtórki. Różne tokenizery i długości rozwiązań wpływają na czas całej pracy.

<!-- docs:section hypotheses -->
## Jak interpretować różnice

Wspólny JSON wymaga poprawnego zapisania wielu funkcji w jednej odpowiedzi, łącznie z cudzysłowami i wcięciami. To możliwe źródło rozbieżności względem osobnych zadań. Równocześnie zmieniają się instrukcja i budżet tokenów, więc ten test nie rozstrzyga samodzielnego wpływu formatu.

<!-- docs:section limitations -->
## Ograniczenia

To pojedyncza próba dziesięciu małych zadań w Pythonie, w tym dwóch dotyczących parzystości. Testy struktury kodu nie stanowią dowodu jego złożoności obliczeniowej. Różne zadania w obu profilach wykluczają przypisanie zmiany trafności samemu rozmiarowi kontekstu. Nie badaliśmy sesji równoległych, pracy z obrazami, pełnych zmian w repozytorium, jakości recenzji PR ani wydajności produkcyjnego serwera OQLLM. Krótsze skoki użycia pamięci między próbkami mogły zostać pominięte.

<!-- docs:section recommendations -->
## Zalecenia

Dla szybkich zadań i refaktoryzacji zachować Qwen3.5 4B, dzieląc pracę na pojedyncze funkcje. Gdy priorytetem jest poprawność trudniejszej funkcji, Gemma 4 12B Q3_K_M zasługuje na osobny test na zmianach w docelowym repozytorium. Przed ewentualną zmianą roli modelu warto porównać recenzje tych samych PR-ów przez OQLLM, łącznie z opóźnieniami i fałszywymi alarmami. Ten eksperyment nie uzasadnia globalnego przełączenia Validatora.
