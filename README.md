# ymir-libjail-go-bindings

Каркас отдельного Go-модуля для работы с системной libjail на **FreeBSD 15**
через cgo. Имя Go-пакета — `jail`, путь импорта —
`ymir-libjail-go-bindings/lib`. Публичный API пока не реализован.

## Структура

```text
ymir-libjail-go-bindings/
├── go.mod
├── README.md
├── LICENSE
├── lib/
│   ├── jail.go
│   ├── errors.go
│   ├── jail_freebsd.go
│   └── jail_other.go
├── internal/
│   └── bindings/
│       ├── doc.go
│       ├── bindings_freebsd.go
│       ├── jail_freebsd.h
│       └── jail_freebsd.c
└── examples/
    ├── create/README.md
    └── inspect/README.md
```

`lib/jail.go` — место для публичных типов и контракта операций.
`lib/errors.go` — ошибки с сохранением исходного errno и диагностики.
`lib/jail_freebsd.go` — реализация для FreeBSD с cgo.
`lib/jail_other.go` — место для ответов о неподдерживаемой платформе или отключённом cgo.
`internal/bindings` — преобразование Go ↔ C, управление C-памятью и вызовы библиотеки.

## Границы модуля

Планируемые операции: создание, обновление, чтение параметров, перечисление
и удаление jail. Создание и обновление используют `jailparam_set`,
удаление — системный вызов `jail_remove`.

Агент передаёт уже подготовленный root path. Распаковка образа, монтирование
devfs, назначение IP интерфейсу хоста и RCTL остаются вне этого модуля.
Параметры адресов самой jail входят в управление jail.
Устройство запуска процессов внутри клетки ещё предстоит согласовать.
Модуль не зависит от типов и `driver_errors` агента.

## Проверка каркаса

```sh
go build ./...
```

На FreeBSD для cgo нужны C-компилятор и системная libjail.
Сборка на других платформах проверяет только каркас, а не работу jail.
Интеграционные тесты на FreeBSD появятся вместе с реализацией операций.

Module path пока локальный: `ymir-libjail-go-bindings`.
После выбора адреса репозитория его можно заменить.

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
