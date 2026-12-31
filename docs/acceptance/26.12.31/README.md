# Приёмка 26.12.31

Для парного теста подготовьте проверенные официальные сборки Windows в папках target/core261231/26.12.22 и target/core261231/26.12.31. Запускайте команды из корня проекта.

```powershell
python -B docs/acceptance/26.12.31/pair.py target/core261231/26.12.22/xray.exe target/core261231/26.12.31/xray.exe
foreach ($version in '26.12.22','26.12.31') {
    $env:XRAY_BIN = (Resolve-Path "target/core261231/$version/xray.exe").Path
    cargo test --locked --workspace -- --test-threads=4
}
```

## Одноразовая Debian VM

В отдельный пустой каталог target/core261231/vm поместите официальные архивы Xray-linux-64.zip под именами 26.12.22.zip и 26.12.31.zip. Загрузочный сценарий сверяет SHA-256. В каталоге появятся временные ключи стенда. Используйте его только для теста и не добавляйте в Git.

```powershell
docker build -t feldjaeger-f:debian docs/acceptance/26.12.22
$lab = (Resolve-Path target/core261231/vm).Path
[IO.File]::WriteAllText("$lab/boot.sh", (Get-Content docs/acceptance/26.12.31/boot.sh -Raw).Replace("`r`n","`n"))
docker run --rm --name feldjaeger-261231-lab --pull=never -p 127.0.0.1:22266:22266 -v "${lab}:/lab" feldjaeger-f:debian
```

Дождитесь старта SSH и в другом терминале выполните

```powershell
$env:FJ_YEAR_END_LAB = '1'
cargo test --locked --lib year_end_systemd -- --ignored --nocapture
docker stop feldjaeger-261231-lab
```

Тест проверяет ключ хоста и маркер машины. Для одного файла и каталога он проверяет отказ запуска на незанятом локальной системой адресе, автоматический откат, успешное обновление и восстановление при новом подключении. Для воспроизведения разрыва перед фиксацией результата тест возвращает архив завершённой операции в pending. Проверяются сохранность соседнего файла и отказ перезаписывать сторонние изменения.
