# Приёмка Xray-core 26.12.22

Запуск из корня репозитория. Сценарий Python 3.10+ принимает пути к двум официальным бинарникам в порядке версий. Он проверяет версии, генераторы, API и локальные TCP-соединения. Для VLESS проверяет команду первого запроса без подключения к внешнему серверу. Значения сгенерированных ключей не печатаются.

```powershell
python docs/acceptance/26.12.22/loopback.py testbin/xray.exe target/endpoint-parity-261222/xray.exe
```

## Изолированный Debian с systemd

Тест меняет файлы и запускает службы только в одноразовой VM. Используется Docker с Linux-контейнерами и QEMU без привилегированного режима. Поместите официальные Xray-linux-64.zip в отдельный закрытый каталог target/f-lab под именами 26.11.9.zip и 26.12.22.zip. SHA-256 обоих архивов проверяет boot.sh. Для скрипта требуется LF. Каталог будет содержать временный ключ root тестовой машины. Не используйте его для других данных.

```powershell
$lab = (Resolve-Path target/f-lab).Path
$src = 'docs/acceptance/26.12.22'
docker build -t feldjaeger-f:debian $src
[IO.File]::WriteAllText("$lab/boot.sh", (Get-Content "$src/boot.sh" -Raw).Replace("`r`n", "`n"))
docker run --rm --name feldjaeger-f-vm --pull=never -p 127.0.0.1:22265:22265 -v "${lab}:/lab" feldjaeger-f:debian
```

После запуска fj-ssh.service в другом терминале выполните

```powershell
$env:FELDJAEGER_SYSTEMD_FIXTURE='1'
cargo test --locked --lib systemd_acceptance -- --ignored --test-threads=1 --nocapture
```

Тест сверяет ключ хоста и маркер стенда, выполняет Discovery, проверяет отказ до записи, успешную замену, ошибку привязки адреса и восстановление прежней пары с повторным запуском для обоих вариантов хранения. Бинарники переключает тестовая обвязка. Сетевой install-release.sh и автоматический откат приложения этим сценарием не проверяются.

После проверки остановите контейнер `docker stop feldjaeger-f-vm` и удалите временные identity и known_hosts из target/f-lab.
