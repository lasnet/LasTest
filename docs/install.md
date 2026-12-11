# Установка LasTest

Для готового образа Linux `amd64` нужны Docker и Docker Compose. API и worker используют один образ и общий том `lastest-data`.

## Запуск и первый вход

```bash
docker compose up -d
docker compose exec api lastest admin setup-code
```

Откройте `http://127.0.0.1:8080`. На экране **Create the first administrator** введите поле `code` из вывода команды, имя и пароль от 12 символов. Затем войдите под созданной учётной записью.

Код выдаётся локальной командой, действует 15 минут и погашается при создании первого пользователя. Повторный выпуск заменяет предыдущий код. Пароль администратора задаётся в браузере. После создания аккаунта форма настройки закрывается. Для установки без браузера можно выполнить `docker compose exec api lastest admin bootstrap --username admin` и ввести пароль в терминале.

## Доступ с других машин

Создайте `.env` из `.env.example` только если нужно изменить настройки. Docker Compose читает `.env` автоматически.

| Доступ | Настройки |
| --- | --- |
| С Docker-хоста по HTTP | `LASTEST_HOST_IP=127.0.0.1` и `LASTEST_SECURE_COOKIES=false` по умолчанию |
| Из доверенной LAN или VPN | IP интерфейса Docker-хоста в `LASTEST_HOST_IP`. На обеих машинах открывайте этот IP. |
| Через HTTPS reverse proxy | `LASTEST_HOST_IP=127.0.0.1` и `LASTEST_SECURE_COOKIES=true` |

Порт задаётся через `LASTEST_PORT`, по умолчанию `8080`. После изменения `.env` выполните `docker compose up -d`. Диапазоны для задач настраиваются отдельно через `LASTEST_INTERNAL_RANGES`.

## Обновление образа и данных

По умолчанию Compose использует `ghcr.io/lasnet/lastest:dev`. Для закрепления сборки можно указать `LASTEST_IMAGE=ghcr.io/lasnet/lastest@sha256:...` в `.env`. Digest доступен в итогах запуска GitHub Actions.

```bash
docker compose pull
docker compose up -d --no-build --pull never
docker compose ps
curl -fsS http://127.0.0.1:8080/api/health/ready
```

Если API привязан к другому адресу, используйте этот адрес для проверки. Для дополнительной диагностики выполните `docker compose run --rm api doctor`.

При переходе со старого Compose сначала остановите его из старой копии командой `down`, сохранив том. Имя тома можно увидеть через `docker volume ls --filter name=lastest`. Укажите его в новом `.env` как `LASTEST_DATA_VOLUME`, чтобы подключить существующие аккаунты, проекты и результаты. При первом старте SQLite применит новую миграцию. Для чистой установки используйте пустой том.

Для внешних скриптов обновите префикс маршрутов на `/api`. Встроенный интерфейс и CLI уже используют новые адреса.

## HTTPS через reverse proxy

Для HTTPS используйте доверенный reverse proxy на Docker-хосте и задайте `LASTEST_HOST_IP=127.0.0.1`.

Пример Caddy:

```caddy
lastest.example.internal {
    reverse_proxy 127.0.0.1:8080
}
```

Условия:

- `LASTEST_SECURE_COOKIES=true`;
- браузер открывает только HTTPS URL прокси;
- прокси передаёт исходный `Host` и не ослабляет `Origin`;
- порт 8080 не публикуется во внешнюю сеть.

Проверка: после входа cookie `lastest_session` имеет `HttpOnly`, `Secure`, `SameSite=Strict`; изменяющий запрос без совпадающего `Origin` возвращает `403 csrf_failed`.

## Права тома и ограничения

Образ работает как UID/GID `10001:10001`, без root, с `cap_drop: ALL` и `no-new-privileges`. Для bind mount заранее выдайте права:

```bash
install -d -m 0750 -o 10001 -g 10001 /srv/lastest-data
```

Настройки роста:

- SQLite WAL на локальном томе, короткие транзакции, `busy_timeout`;
- `max_artifact_bytes`, `max_body_bytes`, `max_queue_targets`, `max_crawl_pages`, `max_wordlist_entries` (только HTTP paths; для DNS-словарей лимит снят);
- Docker logging ограничен `20m × 5`;
- `retention_days` задокументирован; автоматическое удаление доказательств не включено в первый релиз, очистку выполняйте по инструкции [rollback.md](rollback.md).

## Конфигурация

Шаблон: `config/lastest.toml.example`. Файл передаётся через `LASTEST_CONFIG`. Основные env-overrides: `LASTEST_DATA_DIR`, `LASTEST_BIND`, `LASTEST_MAX_CONCURRENT_JOBS`, `LASTEST_DNS_SERVER`, `LASTEST_SECURE_COOKIES`, `LASTEST_INTERNAL_RANGES`, `LASTEST_CERTSPOTTER_TOKEN`, `LASTEST_CENSYS_API_ID`, `LASTEST_CENSYS_API_SECRET`, `LASTEST_CENSYS_PAT`, `LASTEST_CENSYS_ORGANIZATION_ID`, `LASTEST_CENSYS_PLATFORM_URL`, `LASTEST_PROVIDER_CACHE_TTL_SECONDS`, `LASTEST_PROVIDER_NEGATIVE_CACHE_TTL_SECONDS`, `LASTEST_NMAP_PATH`, `LASTEST_SUBFINDER_PATH`, `LASTEST_DNSMAP_PATH`, `LASTEST_DNSMAP_TIMEOUT_SECONDS`, `LASTEST_LOG_LEVEL`.

Ключи из Settings → API имеют приоритет над TOML/env и применяются при старте задачи. Cert Spotter использует `certspotter_token` как резервный источник. Для Censys Platform v3 резервный источник — `censys_pat` / `LASTEST_CENSYS_PAT`. Для платных организаций по-прежнему можно задать `censys_organization_id`. Без PAT полная legacy-пара `censys_api_id` + `censys_api_secret` используется только в Reverse IP; неполная пара считается ошибкой конфигурации. После изменения TOML/env перезапустите API и worker.

Сохранённые ключи шифруются в SQLite. Ключ шифрования `providers.key` создаётся в общем data dir API и worker с правами 0600 на Unix. Обычный `lastest backup` включает базу со словарями и зашифрованными ключами. Для восстановления сохранённых ключей на другом томе нужен соответствующий `providers.key`; храните его отдельно от архива и перенесите с прежними правами доступа. Кэш и лимитер провайдеров общие для установки; TTL, размер, cooldown и число повторов настраиваются в `provider_*` и `discovery_*` полях.

Docker-образ включает dnsx 1.3.1. Вне Docker задайте `dnsx_path` / `LASTEST_DNSX_PATH`. Без бинарника задача недоступна. Классический dnsmap больше не запускается. В Scans → Subdomain Enumeration доступны выбор словаря, 4/8/16 параллельных имён (default 8), лимит DNS-запросов/с (default 50) и Dedicated/System DNS. Все A/AAAA-запросы, повторы, wildcard и TCP fallback идут через один локальный ограничитель. Число параллельных имён не является частотой DNS-запросов.

Настройки `.env` Compose (TOML не нужен):

```dotenv
LASTEST_DNSX_PATH=/usr/local/bin/dnsx
LASTEST_DNS_WORDLIST_TIMEOUT_SECONDS=7200
LASTEST_DNS_WORDLIST_RESOLVER=1.1.1.1:53
LASTEST_DNS_WORDLIST_RATE=100
```

`RESOLVER` — отдельный рекурсивный DNS-сервер для режима Dedicated, только буквальный IP:port, без fallback на системный DNS. Для внутренних/split-horizon имён укажите соответствующий внутренний DNS. Режим System использует `LASTEST_DNS_SERVER` (если задан) или системный DNS worker и тоже ограничивает запросы. `RATE` задаёт потолок настройки Scans (1–100); начальный лимит задачи — 50 запросов/с или меньший потолок установки. При ошибках DNS применяется пауза, после восьми последовательных сбоев задача останавливается с частичным результатом. Повторы ограничены. Таймаут охватывает подготовку, wildcard и обход списка; сохранение итогового артефакта выполняется после остановки трафика. Старые `LASTEST_DNSMAP_TIMEOUT_SECONDS` / TOML `dnsmap_timeout_seconds` принимаются как резервные имена таймаута. Новое имя env имеет приоритет. Старые задания с высокой параллельностью исполняются через dnsx с безопасным default 8; новые задания принимают 4/8/16.

После изменения `.env` выполните `docker compose up -d`. Увеличение таймаута не повышает пропускную способность DNS. При 50 запросах/с отправка 10 000 пар A/AAAA требует около 400 секунд до учёта ожиданий и повторов; это расчёт, не гарантия времени для внешнего домена.

Worker выполняет до четырёх независимых заданий одновременно по умолчанию. Лимит задаётся через `max_concurrent_jobs` в TOML или `LASTEST_MAX_CONCURRENT_JOBS` (положительное целое число; env имеет приоритет). В Compose значение по умолчанию — 4. При нескольких процессах worker лимит применяется к каждому из них. Значение 1 сохраняет последовательное выполнение. Этапы одной цепочки `All in one` ждут публикации результатов предыдущего этапа при любом лимите. Обычные готовые задания берутся в порядке поступления; словарь ждёт готовых обычных проверок и свободного слота перебора. Порядок поступления сохраняется среди заданий одного приоритета, в том числе при одинаковом времени создания с точностью до секунды. Захват задания атомарный между worker. При остановке worker перестаёт брать задания и завершает отмену уже запущенных задач.

Внутренние диапазоны — только явно заданные администратором. Адреса метаданных (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) блокируются всегда. DNS-имя в scope не даёт разрешения на сканирование всех портов его IP.

## Локальная сборка

```bash
docker build -t lastest:local .
LASTEST_IMAGE=lastest:local docker compose up -d --no-build --pull never
```

Для сборки с нуля добавьте `--pull --no-cache` к `docker build`. Если нужна чистая база, команда `docker compose down -v` удаляет том LasTest с аккаунтами, проектами и результатами. После запуска на пустом томе снова получите код из раздела «Запуск и первый вход».

Для сквозной проверки запуска используйте `./scripts/e2e.sh` с `LASTEST_IMAGE` по digest или локальному image ID. Скрипт создаёт собственные контейнеры, сеть и том и выполняет тестовую задачу.

Стандартный host endpoint Censys Platform v3:
`https://api.platform.censys.io/v3/global/asset/host/{ip}`.
Путь и Bearer PAT сверены с [официальным API Censys](https://docs.censys.com/reference/v3-globaldata-asset-host).
Последнее слово `globaldata` в имени страницы документации не является частью URL API.

## Пассивный сбор URL

Docker-образ включает `gau` 2.2.4. Вне Docker задайте абсолютные пути к установленным исполняемым файлам через `gau_path` / `LASTEST_GAU_PATH` и `waybackurls_path` / `LASTEST_WAYBACKURLS_PATH` на API и worker. API использует те же пути, чтобы показать доступные источники в настройках. По умолчанию внешнему клиенту отводится 60 секунд на одно имя. Настройка `url_tools_timeout_seconds` / `LASTEST_URL_TOOLS_TIMEOUT_SECONDS` задаёт этот лимит.

Релиз `waybackurls` 0.1.0 опубликован без указанной лицензии. Для Compose подключите установленный Linux-бинарник нужной архитектуры через override-файл и добавьте в `.env` строку `LASTEST_WAYBACKURLS_PATH=/usr/local/bin/waybackurls`. Бинарник должен быть исполняемым для пользователя контейнера (UID 10001). [Репозиторий waybackurls](https://github.com/tomnomnom/waybackurls/tree/v0.1.0)

```yaml
services:
  api:
    volumes:
      - /absolute/host/path/waybackurls:/usr/local/bin/waybackurls:ro
  worker:
    volumes:
      - /absolute/host/path/waybackurls:/usr/local/bin/waybackurls:ro
```

Без готового бинарника для своей архитектуры соберите его из закреплённого релиза с помощью `go install github.com/tomnomnom/waybackurls@v0.1.0` на подходящей Linux-машине. [Исходный релиз](https://github.com/tomnomnom/waybackurls/tree/v0.1.0)

## Port Scanning через SOCKS

В Port Scanning · Settings можно выбрать Combined results или один сохранённый
список из Administration → SOCKS. `tcp.connect` подключается к SOCKS4/5 нативно и не
требует внешних программ. Для `nmap.profile` через прокси нужен proxychains-ng; Nmap
и `proxychains4` входят в Docker-образ, а стандартные пути уже заданы:

```toml
nmap_path = "/usr/bin/nmap"
proxychains_path = "/usr/bin/proxychains4"
```

Для native-установки задайте те же абсолютные пути в TOML или через
`LASTEST_NMAP_PATH` / `LASTEST_PROXYCHAINS_PATH` на API и worker. API читает пути,
чтобы показать доступность режима в Port Scanning · Settings. Прокси-хосты
проверяются по `NetworkPolicy`, как и при health-check; внутренние адреса прокси
требуют `LASTEST_INTERNAL_RANGES`. Nmap через прокси выполняет только `-sT`
discovery без определения версий служб. По умолчанию на порт или цель выбираются
3 разных прокси и требуется 2 подтверждения; значения меняются в настройках задачи
в диапазоне 1–10.
