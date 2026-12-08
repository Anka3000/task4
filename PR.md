# Pull Request Task 4

Anna Piasta 347429

Badana aplikacja: **Java** (`spring-thymeleaf-crud-example`, Spring Boot).

---

# Zadanie 1 (opcjonalne) — Trivy na lokalnie zbudowanym obrazie Dockera

Celem zadania jest przeprowadzenie skanu obrazu kontenerowego narzędziem Trivy oraz weryfikacja zwracanego raportu bezpieczeństwa.

## Budowa obrazu

```
docker build -t myapp:latest .
```

Pierwsza próba budowy zakończyła się błędem:

```
ERROR: failed to solve: openjdk:11-jdk-slim: ... docker.io/library/openjdk:11-jdk-slim: not found
```

Oficjalny obraz `openjdk` został wycofany z Docker Hub i jego tagi nie są już dostępne. W `Dockerfile` (etap uruchomieniowy) podmieniono obraz bazowy na jego następcę z tą samą wersją Javy:

```diff
- FROM openjdk:11-jdk-slim
+ FROM eclipse-temurin:11-jre
```

Etap budowania (`maven:3.8.3-openjdk-11-slim`) pozostał bez zmian. Po poprawce obraz buduje się poprawnie. Nowy obraz bazowy opiera się na Ubuntu 26.04, więc podatności systemowe różnią się od tych, które miałby oryginalny obraz.

## Uruchomienie Trivy

Trivy uruchomiono w Dockerze. Podłączenie `docker.sock` pozwala skanować obraz zbudowany lokalnie, a wolumen `trivy-cache` przechowuje bazę podatności między uruchomieniami. Wynik zapisano do plików `trivy-report.txt` (tabela) i `trivy-report.json` (pełne dane):

```
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache -v "${PWD}:/out" aquasec/trivy:latest image -o /out/trivy-report.txt myapp:latest
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache -v "${PWD}:/out" aquasec/trivy:latest image --format json -o /out/trivy-report.json myapp:latest
```

## Wyniki

Wykryto **290 podatności**, sekretów w obrazie nie wykryto.

| Poziom | Liczba |
|---|---|
| **CRITICAL** | 22 |
| **HIGH** | 55 |
| MEDIUM | 188 |
| LOW | 25 |

| Źródło | Liczba | Poziomy |
|---|---|---|
| Biblioteki Javy w `app.jar` | 142 | 22 CRITICAL, 55 HIGH, 52 MEDIUM, 13 LOW |
| Pakiety systemu (Ubuntu 26.04) | 147 | 135 MEDIUM, 12 LOW |
| Binarka `usr/bin/pebble` | 1 | 1 MEDIUM |

Wszystkie podatności krytyczne i wysokie pochodzą z zależności aplikacji, a nie z systemu operacyjnego.

### Najważniejsze podatności krytyczne

| Biblioteka (wersja) | CVE | Rodzaj | Wersja z poprawką |
|---|---|---|---|
| spring-beans, spring-webmvc 5.3.9 | CVE-2022-22965 (Spring4Shell) | zdalne wykonanie kodu (RCE) przez data binding | 5.3.18 |
| h2 1.4.200 | CVE-2021-42392, CVE-2022-23221 | RCE przez konsolę H2 i JNDI | 2.1.210 |
| tomcat-embed-core 9.0.50 | CVE-2025-24813 i 8 innych | RCE przez partial PUT, obejście uwierzytelniania | 9.0.99 i nowsze |
| thymeleaf, thymeleaf-spring5 3.0.12 | CVE-2021-43466, CVE-2026-40477, CVE-2026-40478, CVE-2026-41901 | Server-Side Template Injection | 3.1.5 |
| spring-web 5.3.9 | CVE-2016-1000027 | niebezpieczna deserializacja | 6.0.0 |
| spring-webmvc 5.3.9 | CVE-2023-20860, CVE-2026-47884 | obejście zabezpieczeń, RCE przez `XsltView` | 5.3.26, 7.0.9 |

### Wybrane podatności wysokie

- **snakeyaml 1.28**: CVE-2022-1471, RCE przez deserializację w konstruktorze YAML.
- **jackson-databind 2.12.4**: kilka podatności DoS (głęboko zagnieżdżone tablice) oraz obejście walidatora typów prowadzące do wykonania kodu.
- **logback 1.2.4**: CVE-2023-6378, podatność serializacji w module receiver.
- **h2 1.4.200**: XXE (CVE-2021-23463) i przejęcie konsoli administracyjnej (CVE-2022-45868).
- **tomcat-embed-core 9.0.50**: request smuggling, DoS przez HTTP/2 i multipart, path traversal.

## Wnioski

Prawie całe ryzyko wynika z przestarzałego Spring Boota 2.5.3 i zależności, które ze sobą ciągnie (Spring Framework 5.3.9, Tomcat 9.0.50, Thymeleaf 3.0.12, Jackson 2.12.4). Najskuteczniejszą naprawą jest podniesienie wersji Spring Boota w `pom.xml` oraz aktualizacja bazy H2 do wersji 2.x. Sama wymiana obrazu bazowego nie usuwa podatności krytycznych, ponieważ znajdują się one w pliku JAR aplikacji.

Test działa poprawnie: Trivy wykrył zarówno podatności systemowe, jak i podatności bibliotek Javy, i przypisał im poziomy ryzyka.

---

# Zadanie 2 (opcjonalne) — SAST z wykorzystaniem Semgrep

Celem zadania jest zapoznanie się z narzędziem Semgrep do statycznej analizy kodu (SAST) i weryfikacja, jakie błędy i podatności wykrywa w kodzie źródłowym.

## Uruchomienie Semgrep

Semgrep uruchomiono w Dockerze w katalogu głównym repozytorium. Komenda z treści zadania (domyślne reguły, `--config auto`), z wynikiem zapisanym do pliku:

```
docker run --rm -v "${PWD}:/src" -w /src returntocorp/semgrep semgrep scan --json > semgrep-report.json
```

Dla porównania wykonano też skany z innymi zestawami reguł:

| Zestaw reguł | Liczba reguł | Znaleziska |
|---|---|---|
| `auto` (domyślny, komenda z zadania) | 448 | **13** |
| `p/security-audit` (zestaw z przykładowego workflow CI w zadaniu 3) | 99 | 0 |
| `p/java`, `p/owasp-top-ten`, `p/secrets` | 242 | 2 |

Przeskanowano około 1780 plików. Pominięto 3 pliki większe niż 1 MB.

## Wyniki (`--config auto`)

| Poziom | Plik | Reguła | Liczba |
|---|---|---|---|
| ERROR | `Dockerfile:22` | `missing-user-entrypoint` | 1 |
| ERROR | `static/vendors/jquery-mask/Dockerfile:4` | `missing-user` | 1 |
| WARNING | `static/vendors/bootstrap/js/*.js`, `static/vendors/fontawesome/js/fontawesome.js`, `static/vendors/jquery-mask/src/jquery.mask.js` | `detect-non-literal-regexp` (ReDoS) | 10 |
| WARNING | `static/vendors/jquery-mask/deploy.rb:44` | `dangerous-subshell` | 1 |

### Analiza znalezisk

- **Brak `USER` w `Dockerfile` aplikacji (ERROR) — trafne.** Kontener uruchamia aplikację jako `root`. Jeśli atakujący przejmie proces aplikacji (np. przez Spring4Shell wykryty przez Trivy), uzyska uprawnienia roota w kontenerze. Poprawka: utworzenie użytkownika bez uprawnień i dodanie `USER` przed `ENTRYPOINT`.
- **Brak `USER` w `vendors/jquery-mask/Dockerfile` (ERROR) — bez znaczenia dla aplikacji.** To plik ze źródeł biblioteki jQuery Mask, skopiowanej do katalogu statycznego. Nie jest używany do budowy obrazu.
- **ReDoS w bibliotekach JS (WARNING) — fałszywie pozytywne.** Bootstrap, Font Awesome i jQuery Mask budują wyrażenia regularne z argumentów, ale wartości pochodzą z konfiguracji samych bibliotek lub z kodu strony, a nie od użytkownika.
- **`dangerous-subshell` w `deploy.rb` (WARNING) — bez znaczenia dla aplikacji.** To skrypt publikowania biblioteki jQuery Mask, który nie jest uruchamiany przez aplikację.

Wniosek: z 13 znalezisk tylko jedno (brak `USER` w głównym `Dockerfile`) realnie dotyczy aplikacji. Pozostałe 12 dotyczy kodu bibliotek zewnętrznych w `src/main/resources/static/vendors`. W praktyce ten katalog warto dodać do `.semgrepignore`, żeby nie zaciemniał raportu.

## Podatności niewykryte przez Semgrep

Żaden z zestawów reguł nie zgłosił problemów w kodzie Javy ani w szablonach. Ręczny przegląd wykazał jednak:

| Plik | Problem | Ocena |
|---|---|---|
| `src/main/resources/templates/students.html:33-41` | `th:utext` przy polach studenta (`name`, `email`, `street`, `city` i inne) | **Stored XSS.** `th:utext` wyświetla wartość bez escapowania HTML, więc skrypt wpisany w formularzu wykona się u każdego, kto otworzy listę studentów. Poprawka: `th:text`. |
| `src/main/resources/application.properties` | `spring.database.password=1qaz@WSX` | Hasło zapisane w kodzie jawnym tekstem (nie wykryte nawet przez `p/secrets`). |
| `src/main/resources/application.properties` | `spring.datasource.password=h2` | Domyślne hasło bazy H2 w pamięci, niskie ryzyko. |

Pokazuje to ograniczenie SAST: Semgrep znajduje tylko wzorce, dla których istnieją reguły. Darmowe zestawy reguł nie obejmują m.in. `th:utext` w szablonach Thymeleaf.

## Porównanie z Trivy (zadanie 1)

| | Trivy (SCA) | Semgrep (SAST) |
|---|---|---|
| Co analizuje | wersje bibliotek i pakietów systemowych w obrazie | kod źródłowy i pliki konfiguracyjne |
| Co znalazł | 290 znanych CVE, w tym 22 krytyczne | 13 znalezisk, z czego 1 istotne |
| Czego nie widzi | błędów we własnym kodzie aplikacji | podatności w wersjach zależności |

Narzędzia się uzupełniają: Trivy wskazuje przestarzałe biblioteki, a Semgrep błędy konfiguracji i kodu. Żadne z nich nie wykryło XSS w szablonie, co pokazuje potrzebę testów dynamicznych (DAST, zadanie 4) oraz ręcznego przeglądu kodu.

---

# Zadanie 3 (obowiązkowe) — proces CI/CD z Trivy i Semgrep

Celem zadania jest zbudowanie procesu CI w GitHub Actions, który automatycznie skanuje obraz kontenera narzędziem Trivy i uruchamia SAST narzędziem Semgrep.

## Workflow

Dodano plik `.github/workflows/security-scan.yml`. Workflow uruchamia się przy każdym pushu do `main` i przy każdym Pull Requeście do `main`:

1. **Check out code** — pobranie kodu repozytorium.
2. **Build Docker image** — `docker build -t myapp:latest .` (z poprawionym `Dockerfile` z zadania 1).
3. **Run Trivy scan** — skan obrazu `myapp:latest` pod kątem podatności systemowych (`os`) i bibliotek (`library`), wynik w formie tabeli.
4. **Run Semgrep SAST** — skan kodu źródłowego regułami `p/security-audit`; flaga `--error` przerywa job, jeśli zostaną wykryte błędy.

## Zmiany względem przykładu z treści zadania

| Przykład z zadania | W workflow | Powód |
|---|---|---|
| `actions/checkout@v2` | `actions/checkout@v4` | v2 działa na wycofanym Node 12 |
| `aquasecurity/trivy-action@v0.10.0` | `aquasecurity/trivy-action@v0.36.0` | bardzo stara wersja akcji |
| `sudo pip install semgrep` | Semgrep uruchamiany z obrazu `returntocorp/semgrep` | na `ubuntu-latest` instalacja przez systemowy `pip` kończy się błędem `externally-managed-environment` |
| — | akcje przypięte do pełnych hashy commitów | tag można przesunąć na inny commit; hash gwarantuje, że uruchamiany jest zawsze ten sam, sprawdzony kod (ochrona przed atakiem na łańcuch dostaw) |
| — | `permissions: contents: read` | job dostaje tylko uprawnienia potrzebne do odczytu kodu |

## Wynik

Link do wykonanego joba: https://github.com/Anka3000/task4/actions/runs/48160371456/job/147818261759

---

# Zadanie 4 (obowiązkowe) — uruchomienie aplikacji i DAST z OWASP ZAP

Celem zadania jest weryfikacja bezpieczeństwa działającej aplikacji narzędziem OWASP ZAP i porównanie wyników DAST z wynikami SAST (Semgrep) i SCA (Trivy).

## Uruchomienie

Aplikacja uruchomiona z obrazu z zadania 1, dostępna pod `http://localhost:8080`:

```
docker run -d -p 8080:8080 myapp:latest
```

Skan ZAP w trybie baseline (wersja dla PowerShella, raport zapisywany do katalogu `zap`):

```
docker run --rm -v "${PWD}\zap:/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py -t http://host.docker.internal:8080 -r zap_report.html -J zap_report.json
```

ZAP przeszukał aplikację (`/`, `/students`, `/students/new`, `/students/{id}`) i zakończył skan wynikiem: **0 FAIL, 11 WARN, 57 PASS**.

## Wyniki ZAP

| Ryzyko | Alert | CWE | Wystąpienia |
|---|---|---|---|
| Medium | Missing Anti-clickjacking Header (brak `X-Frame-Options` / `frame-ancestors`) | 1021 | 5 |
| Medium | Content Security Policy (CSP) Header Not Set | 693 | 5 |
| Medium | Absence of Anti-CSRF Tokens (formularze dodawania i edycji studenta) | 352 | 2 |
| Medium | Session ID in URL Rewrite (`;jsessionid=...` w adresie URL) | 598 | 1 |
| Low | X-Content-Type-Options Header Missing | 693 | 5 |
| Low | Permissions Policy Header Not Set | 693 | 5 |
| Low | Cross-Origin-Embedder/Opener/Resource-Policy Header Missing | 693 | 15 |
| Low | Cookie without SameSite Attribute (`JSESSIONID`) | 1275 | 1 |
| Informational | Session Management Response Identified, Storable/Non-Storable Content, Modern Web Application | — | 10 |

Odpowiedź aplikacji rzeczywiście nie zawiera żadnych nagłówków bezpieczeństwa — serwer zwraca jedynie `Content-Type`, `Content-Language`, `Date` i nagłówki połączenia.

## Weryfikacja ręczna

ZAP w trybie baseline wykonuje tylko skan **pasywny** — analizuje odpowiedzi, ale nie wysyła ataków. Dlatego dodatkowo sprawdzono ręcznie podatności wskazane wcześniej:

- **Stored XSS — potwierdzony.** Dodanie studenta z imieniem `<img src=x onerror=alert(1)>` (żądanie POST na `/students/new`) powoduje, że na liście studentów pojawia się niezescapowany kod HTML: `<td><img src=x onerror=alert(1)></td>`. Skrypt wykonuje się u każdego, kto otworzy `/students`. Przyczyna: `th:utext` w `templates/students.html`.
- **Brak ochrony CSRF — potwierdzony.** To samo żądanie POST zostało przyjęte bez żadnego tokenu (odpowiedź `302`). Dodatkowo usuwanie studenta odbywa się zwykłym żądaniem `GET /students/{id}/delete`, więc wystarczy, że użytkownik aplikacji wejdzie na spreparowany link lub stronę z obrazkiem wskazującym ten adres.

## Porównanie DAST z SAST i SCA

| Podatność | ZAP (DAST) | Semgrep (SAST) | Trivy (SCA) |
|---|---|---|---|
| Brak nagłówków bezpieczeństwa (CSP, X-Frame-Options, X-Content-Type-Options i inne) | **tak** | nie | nie |
| Brak tokenów anti-CSRF w formularzach | **tak** | nie | nie |
| Identyfikator sesji w URL, ciasteczko bez `SameSite` | **tak** | nie | nie |
| Stored XSS przez `th:utext` | nie (tylko ręcznie) | nie | nie |
| Znane CVE w bibliotekach (Spring4Shell, H2, Tomcat, Thymeleaf…) | nie | nie | **tak** |
| Kontener uruchamiany jako `root` (brak `USER`) | nie | **tak** | nie |
| Hasło zapisane w `application.properties` | nie | nie | nie (tylko ręcznie) |

### Podatności wykryte przez DAST, a niewykryte przez SAST/SCA

ZAP wykrył problemy **konfiguracji działającej aplikacji**: brak nagłówków bezpieczeństwa HTTP, brak ochrony CSRF, przekazywanie identyfikatora sesji w adresie URL oraz ciasteczko sesyjne bez atrybutu `SameSite`.

### Dlaczego wyniki się różnią

- **Tych problemów nie ma w kodzie jako konkretnej linii.** Brak nagłówka czy tokenu CSRF to *brak* kodu (np. brak Spring Security i jego konfiguracji), a nie błędny wzorzec, który SAST mógłby dopasować. Nagłówki i ciasteczka powstają dopiero w czasie działania — ustawia je osadzony Tomcat i Spring Boot na podstawie konfiguracji domyślnej. DAST widzi rzeczywiste odpowiedzi HTTP, więc wykrywa je od razu.
- **SCA (Trivy) sprawdza tylko wersje komponentów** i porównuje je z bazą znanych CVE. Nie analizuje, jak aplikacja jest skonfigurowana ani jak się zachowuje. Z kolei DAST nie widzi wersji bibliotek, dlatego nie wykrył żadnej z 22 krytycznych podatności znalezionych przez Trivy — nawet Spring4Shell, który dotyczy tej aplikacji.
- **SAST (Semgrep) widzi kod, ale nie środowisko uruchomieniowe** i zna tylko wzorce, dla których ma reguły. Wykrył brak `USER` w Dockerfile, czego DAST nie ma szans zobaczyć z zewnątrz.
- **Skan baseline ZAP jest pasywny**, więc nie wykrył stored XSS. Do tego potrzebny jest skan aktywny (`zap-full-scan.py`), który wysyła payloady do formularzy, albo test ręczny. XSS nie wykrył też Semgrep, bo darmowe reguły nie obejmują `th:utext` w szablonach Thymeleaf.

### Wnioski

Każde z narzędzi pokrywa inną warstwę: SCA — zależności, SAST — kod źródłowy i konfigurację budowania, DAST — zachowanie działającej aplikacji. Żadne z nich osobno nie daje pełnego obrazu, a najpoważniejsza podatność logiki aplikacji (stored XSS) została potwierdzona dopiero ręcznie. Dlatego w procesie CI/CD warto łączyć wszystkie trzy rodzaje testów i uzupełniać je ręcznym przeglądem.

Zalecane poprawki wynikające z DAST: dodanie Spring Security (tokeny CSRF, nagłówki bezpieczeństwa), ustawienie `server.servlet.session.tracking-modes=cookie` oraz atrybutu `SameSite` dla ciasteczka sesyjnego, zamiana usuwania przez `GET` na `POST`, a także zamiana `th:utext` na `th:text`.