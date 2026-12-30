# ymir-libjail-go-bindings

Go-модуль для работы с системной libjail на **FreeBSD 15**
через cgo. Имя Go-пакета — `libjail`, путь импорта —
`ymir-libjail-go-bindings/lib`.

## Структура

```text
ymir-libjail-go-bindings/
├── go.mod
├── README.md
├── LICENSE
├── lib/
│   ├── jail.go
│   ├── jail_other.go
│   ├── bindings_common_freebsd.go
│   ├── bindings_freebsd.go
│   ├── bindings_descriptors_freebsd.go
│   ├── error_reports.go
│   ├── jail_freebsd.h
│   └── jail_freebsd.c
└── examples/
    ├── create/README.md
    └── inspect/README.md
```

`lib/` — публичный пакет `libjail`: Go API, преобразование типов Go ↔ C,
управление C-памятью и прямые вызовы библиотеки. Дополнительного слоя обёрток нет.
`lib/error_reports.go` — ошибки с сохранением исходного errno и диагностики.
`lib/jail_other.go` — каркас для неподдерживаемых платформ и отключённого cgo.

## Границы модуля

Реализованы операции: создание, обновление, чтение параметров, перечисление
и удаление jail. Создание и обновление используют `jailparam_set`,
удаление — системный вызов `jail_remove` или `jail_remove_jd` в зависимости от сборки.

Агент передаёт уже подготовленный root path. Распаковка образа, монтирование
devfs, назначение IP интерфейсу хоста и RCTL остаются вне этого модуля.
Параметры адресов самой jail входят в управление jail.
Устройство запуска процессов внутри клетки ещё предстоит согласовать.
Модуль не зависит от типов и `driver_errors` агента.

## Сборка

```sh
go build ./...
```

На FreeBSD для cgo нужны C-компилятор и системная libjail.
Сборка на других платформах проверяет только каркас, а не работу jail.
Интеграционные тесты включаются отдельно тегом `jail_integration` (см. ниже).

Module path пока локальный: `ymir-libjail-go-bindings`.
После выбора адреса репозитория его можно заменить.

## Режимы сборки

На FreeBSD с включённым cgo выбирается одна реализация:

```sh
CGO_ENABLED=1 go build ./...                       # JID
CGO_ENABLED=1 go build -tags jail_descriptors ./... # fd
```

Тег `jail_descriptors` включает `ENABLE_JAILS_DESCRIPTORS` для C автоматически.
Нужны заголовки, libjail и ядро с поддержкой `JAIL_GET_DESC`, `JAIL_USE_DESC`
и `jail_remove_jd`. Отдельно передавать этот макрос через `CGO_CFLAGS` не нужно.

Общие типы находятся в `bindings_common_freebsd.go`. Взаимоисключающие реализации —
в `bindings_freebsd.go` и `bindings_descriptors_freebsd.go`. Все файлы находятся в `lib/`.

```go
import "ymir-libjail-go-bindings/lib"

// Обращение к API: libjail.JailLs(), libjail.JailCreate(...) и т.д.
```

| Операция | Обычная сборка | `jail_descriptors` |
| --- | --- | --- |
| `JailCreate(params)` | JID, ошибка | JID, `JailFD`, ошибка |
| `JailCreateOrUpdate(params)` | JID, ошибка | JID, `JailFD`, ошибка |
| `JailUpdate` | `(params)` с name/jid | `(fd JailFD, params)` |
| `JailUpdateParam` | `(jid int, param)` | `(fd JailFD, param)` |
| `JailGetParams` / `JailGetParam` | `(jid int, ...)` | `(fd JailFD, ...)` |
| `JailRemove` | `(jid int)` | `(fd JailFD)` |
| `JailLs()` | Данные jail | Данные jail и поле `Desc JailFD` |

`JailGetID(name)` и `JailGetName(jid)` доступны только в JID-сборке.
В дескрипторной сборке JID и имя читаются через `JailGetParam(fd, "jid")`
и `JailGetParam(fd, "name")`.

Дескрипторы из `JailCreate`, `JailCreateOrUpdate` и `JailLs` принадлежат вызывающему:
закрывайте их через `syscall.Close(int(fd))`. Нулевой fd допустим, ошибочное значение —
`JailFD(-1)`. Чтение, обновление и удаление заимствуют fd и не закрывают его.
Не закрывайте fd параллельно с операциями, которые его используют.

`JailCreateOrUpdate` по текущему контракту C выбирает клетку по name/jid и возвращает
новый fd. Для обновления уже открытой конкретной клетки используйте `JailUpdate(fd, params)`.
Держите полученный дескриптор на протяжении работы с клеткой, чтобы последующие операции
не выбирали другую клетку после повторного использования её JID.

## VS Code

Открывайте `ymir-libjail-go-bindings` как корневую папку VS Code
или отдельную папку multi-root workspace. Конфигурация C/C++ находится
в `.vscode/c_cpp_properties.json`; расширения рекомендованы в
`.vscode/extensions.json`.

Через `C/C++: Select a Configuration` выберите профиль:

- `FreeBSD 15` — при работе непосредственно на FreeBSD с системными заголовками
  и `/usr/bin/cc`.
- `Linux with FreeBSD 15 sysroot` — для локального Clang на Linux и целевой
  архитектуры amd64. Перед запуском VS Code задайте `FREEBSD_SYSROOT` как путь
  к распакованному дереву FreeBSD 15 с заголовками `usr/include/jail.h`,
  `usr/include/sys/jail.h` и их зависимостями. Например:

  ```sh
  export FREEBSD_SYSROOT=/path/to/freebsd15-root
  code .
  ```

В текущей конфигурации переменная `FREEBSD_SYSROOT` задана непосредственно
в секции `env` файла `c_cpp_properties.json`: `/opt/sysroot/FreeBSD15`.
Поэтому передавать её через ярлык сейчас не требуется. Чтобы использовать
окружение процесса вместо фиксированного пути, удалите эту секцию `env`.
Для открытия родительского каталога `ymir` также добавлена конфигурация
в его `.vscode/c_cpp_properties.json`.
Заголовки FreeBSD в репозиторий не включены.
Профили настраивают IntelliSense C/C++; они не настраивают кросс-сборку Go/cgo.

Go/cgo на Linux настроен отдельно в `.vscode/settings.json`: `gopls` использует
`GOOS=freebsd`, `GOARCH=amd64`, `CGO_ENABLED=1` и Clang с sysroot
`/opt/sysroot/FreeBSD15`. В редакторе выбран тег `jail_descriptors`.
Для работы с JID-вариантом задайте `gopls.build.buildFlags` как пустой массив.
Эти настройки применяются при открытии модуля как папки VS Code или отдельной
папки multi-root workspace; вложенный `.vscode` при открытии только родительского
каталога не применяется. На самой FreeBSD уберите Linux-путь и параметры
кросс-компиляции из `CC` (используйте `/usr/bin/cc`).
После изменения настроек выполните `Go: Restart Language Server`.

## Unit-тесты

```sh
python3 tests/unit/run.py
```

Запускаются оба режима Go API (JID и fd) с подменой C-вызовов, без root и настоящих
jail. Нужны Go, Python 3 и нативный C-компилятор. Подробности и границы проверки —
в [tests/unit/README.md](tests/unit/README.md).

## Интеграционные тесты FreeBSD

На тестовом FreeBSD-хосте от root:

```sh
CGO_ENABLED=1 go test -count=1 -v -timeout=5m -tags jail_integration ./tests/integration
CGO_ENABLED=1 go test -count=1 -v -timeout=5m -tags 'jail_integration jail_descriptors' ./tests/integration
```

Это настоящие jail с уникальными именами и автоматической очисткой.
Python и C-подмены не используются. Сценарии, требования и очистка описаны в
[tests/integration/README.md](tests/integration/README.md).
