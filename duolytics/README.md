# Duoray Project

Исходники сервисов на 31 декабря 2026 года. [Приложение Duolytics](duolytics-app.php) обслуживает главную страницу, личный кабинет, счётчик и капчу. [Модуль сервисов](duolytics-services.php) связывает учётные записи с верификацией, правилами доступа и VPN.

| Домен | Точка входа и код |
| --- | --- |
| duolytics.space | [Главная страница](public_html/duolytics.space/index.php) |
| lk.duolytics.space | [Личный кабинет](public_html/lk.duolytics.space/index.php), отчёты и экспорт CSV |
| st.duolytics.space | [Счётчик и приём событий](public_html/st.duolytics.space/index.php) |
| collie.duolytics.space | [Капча и проверка одноразовых токенов](public_html/collie.duolytics.space/index.php) |
| aaa.duolytics.space | [Вход](public_html/aaa.duolytics.space/index.php) и [приложение верификации](duo_verify_engine/app.py) на `/session` |
| rdk.duolytics.space | [Вход](public_html/rdk.duolytics.space/index.php) и [движок блокировки](duo_blocker_engine/app.py) на `/engine` |
| vpn.duolytics.space | [Вход](public_html/vpn.duolytics.space/index.php) и [синхронизация с VPS](vpn/sync.py) |

## Веб-приложение

1. Подготовьте PHP 8.4 с PDO SQLite, GD, cURL и поддержкой сессий. Включите HTTPS.
2. Сохраните структуру каталогов. Корнем каждого сайта должен быть его подкаталог в `public_html`. Общие PHP-файлы и каталоги Python-приложений размещаются рядом с `public_html`.
3. Для других доменов измените имена каталогов и адреса в точках входа, PHP, Python и встроенных скриптах. Счётчик `track.js` и виджет `captcha.js` встроены в [duolytics-app.php](duolytics-app.php).
4. При первом подключении к базе приложение создаст `duolytics-private/duolytics.sqlite`. Процессу PHP нужна запись в этот каталог, обоим Python-приложениям нужен доступ к базе для чтения.
5. Запускайте [очистку](duolytics-cleanup.php) каждые 15 минут. Для установки в домашнем каталоге подойдёт такая запись cron при доступном в `PATH` PHP CLI.

   ```cron
   */15 * * * * php -q "$HOME/duolytics-cleanup.php"
   ```

## Подключение сайта

Создайте проект в личном кабинете и укажите его точный HTTPS-адрес. При добавлении сайта и смене адреса [приложение проверяет](duolytics-robots.php) `/robots.txt` на указанном домене и порту. Сайт можно подключить, только если сервер вернул 404 или 410. При наличии файла, перенаправлении или ошибке проверки адрес не сохраняется.

Вставьте счётчик в шаблон страницы. Атрибут `data-page` задаёт общее имя маршрута, а `data-duration="1"` включает замер времени при включённой настройке проекта. Счётчик суммирует видимые интервалы до 30 минут на просмотр. После возврата на вкладку он продолжает замер без повторного просмотра.

Для капчи разместите виджет внутри формы. На сервере отправьте значение `duo_captcha_token` в поле `token` вместе с `site` и `secret` на `POST /?api=verify` домена капчи. Принимайте форму только после ответа с `ok: true`. Одноразовый токен действует 180 секунд.

## Верификация и блокировка

Оба WSGI-приложения используют Python 3.11. Каждое запускается из собственного каталога через `passenger_wsgi.py`. В шаблонах [верификации](public_html/aaa.duolytics.space/session/.htaccess.example) и [блокера](public_html/rdk.duolytics.space/engine/.htaccess.example) замените `/home/ACCOUNT` и пути к интерпретаторам на локальные значения. Сохраните настроенные файлы как `.htaccess`, если хостинг не создаёт их автоматически.

- Для верификации установите [зависимости](duo_verify_engine/requirements.txt) в окружении приложения. Методы `/session/api/create`, `/session/api/status` и `/session/api/consume` создают проверку, возвращают статус и однократно выдают результат. Сессия действует 15 минут с момента создания. После успеха или отказа результат доступен ещё 15 минут. Интерфейс камеры и его JavaScript находятся в Python-приложении.
- Для блокера задайте правила в кабинете и выполните `python3.11 duo_blocker_engine/app.py --import`. Импортёр загружает DB-IP City Lite и собирает локальную базу `geo.sqlite`. Статус доступен по `/engine/health`. Маршрут `/engine/module.php` выдаёт PHP-модуль для сайта, исходник которого хранится в константе `MODULE`.

### Автоудаление сессий

Запустите [процесс очистки](duo_verify_engine/session_store.py) от пользователя приложения. Он удаляет записи из `sessions.sqlite` по времени `expires`, даже когда нет посетителей. При запуске он сразу очищает просроченные записи. Для работы достаточно Python 3.11 со стандартной библиотекой.

Для установки в `$HOME/duo_verify_engine` с пользовательским systemd и Python 3.11 в `/usr/bin/python3` включите [службу](duo_verify_engine/duoray-verify-cleanup.service).

```sh
install -Dm644 "$HOME/duo_verify_engine/duoray-verify-cleanup.service" "$HOME/.config/systemd/user/duoray-verify-cleanup.service"
systemctl --user daemon-reload
systemctl --user enable --now duoray-verify-cleanup.service
loginctl enable-linger "$USER"
```

На хостинге с cron вместо systemd можно запускать тот же процесс под `flock`. Блокировка исключает вторую копию, а cron перезапускает процесс при остановке.

```cron
* * * * * flock -n "$HOME/duo_verify_engine/cleanup.lock" python3.11 "$HOME/duo_verify_engine/session_store.py"
```

## VPN

Публичная копия читает параметры подключения из окружения. На стороне PHP укажите `DUO_VPN_HOST` с IPv4-адресом своего узла и `DUO_VPN_SYNC_HASH` с SHA-256 ключа синхронизации в виде 64 строчных шестнадцатеричных символов. Хеш вычисляется без перевода строки. Пока параметры не заданы, API синхронизации возвращает HTTP 503.

[Установщик](vpn/install.sh) использует `DUO_VPN_HOST` и запрашивает локальный ключ из 48 строчных шестнадцатеричных символов. [Клиент](vpn/sync.py) работает с Xray и systemd. Перед развёртыванием на своей инфраструктуре проверьте домен API в клиенте и адрес загрузки в установщике.

В [каталоге VMmanager](vpn/vmmanager/) собраны пять отдельных сценариев для установки тестового узла, сетевых правил, настройки и проверки приватности и изменения интервала синхронизации. Базовый таймер срабатывает раз в минуту. [Дополнительный сценарий](vpn/vmmanager/fast-activation-timer.sh) назначает следующий запуск через пять секунд после завершения предыдущего. Скрипты, проверяющие имя машины, ожидают в `DUO_VPN_HOSTNAME` результат `hostname -s` целевого узла.

## Встроенные файлы

Рядом с PHP-модулем опубликованы читаемые копии [sync.py](vpn/sync.py) и [install.sh](vpn/install.sh). Приложение хранит эти файлы в массиве `$assets` в `duolytics-services.php`. При изменении клиента пересчитайте его SHA-256 в установщике, затем обновите соответствующие значения Base64 в массиве.

## Проверки

[GitHub Actions](../.github/workflows/checks.yml) проверяет синтаксис PHP, Python и Bash, запускает тесты счётчика, кабинета, приёма событий и удаления сессий. Для локального запуска из корня репозитория используйте Node.js 24, Python 3.11 и PHP 8.4 с расширениями из раздела «Веб-приложение». Тесты используют временные базы SQLite и локальный PHP-сервер.

```sh
node --test tests/tracker.test.js
python3.11 -B -m unittest discover -s tests -v
```

[Лицензия Kimishimi For GIT](../license.md)
