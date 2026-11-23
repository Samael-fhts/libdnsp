# libdnsp

Каркас C-библиотеки для администрирования DNS Samba DC через MS-DNSP.
Базовая версия исходников — **Samba 4.22.11-alt4 (ALT p11)**.
Лицензия нового кода — **GPL-3.0-or-later**, текст в `LICENSE.md`.

## Состояние

Публичный API ещё не определён. `include/libdnsp/dnsp.h` и рукописные `.c`
содержат только заготовки, без DNS-операций. Версия `0.0.1` не обещает
стабильности API/ABI. Qt и C++ в библиотеке не используются.

```text
include/libdnsp/dnsp.h   публичная точка входа, пока без объявлений операций
src/                    рукописная реализация, пока TODO
samba/idl/              зафиксированные схемы Samba и макросы PIDL
samba/ndr/              только необходимые upstream helper-заголовки
generated/gen_ndr/      NDR-кодеки и RPC-клиент, сгенерированные PIDL 4.22
cmake/                  сборка, явная регенерация и настройки потребителей
build/                  локальные результаты сборки, игнорируются Git
```

CLI, примеры, тесты, RPM-упаковка, `.map` и отдельный каталог документации
на этом этапе не добавлены. C++/Qt-обёртка для ADMC сюда не входит.

## Сборка

Нужны CMake >= 3.20, C-компилятор, pkg-config и SDK/runtime Samba 4.22:
`ndr` ABI 6, `ndr_nbt`, `dcerpc`, `samba-credentials`, `samba-hostconfig`,
`tevent`, `talloc`, а также `libndr-samba-private-samba.so`.

```sh
cmake -S . -B build -DDNSP_BUILD_LIBRARY=ON
cmake --build build
```

Обычная сборка использует сохранённые generated-файлы и не перезаписывает их.
PIDL для неё не требуется. Установка предусматривает `.so`, публичный заголовок,
`LibDnsp::dnsp` для CMake и `libdnsp.pc` для pkg-config. Generated-заголовки
не устанавливаются как публичный API.

Сейчас CMake собирает лишь протокольный слой и пустые модули — это не готовая
клиентская библиотека. Используемая private-библиотека Samba не имеет
гарантии стабильного ABI: её обновления могут требовать пересборки libdnsp.

## Регенерация

Изолированный PIDL установлен отдельно от репозитория:

```text
~/.local/opt/samba-pidl/4.22.11-alt4/bin/pidl
```

Запускатель выбирает собственные Perl-модули; системный PIDL не заменяется.
Внутренний `pidl --version` не равен версии пакета Samba.

Для регенерации не нужен SDK Samba. В том числе на машине со старым SDK:

```sh
cmake -S . -B build -DDNSP_BUILD_LIBRARY=OFF \
  -DPIDL_EXECUTABLE="$HOME/.local/opt/samba-pidl/4.22.11-alt4/bin/pidl"
cmake --build build --target regenerate-ndr
```

Цель явно обновляет восемь файлов в `generated/gen_ndr/`, которые нужно
хранить в Git вместе с IDL. `cmake/GenerateNdr.cmake` меняет только пути
`#include`, адаптируя Samba source tree к установленному SDK. Подробности
источников и контрольные суммы — в `samba/README.md`.

Предупреждения PIDL об устаревших `helper()` и `subcontext()` исходят из
зафиксированных upstream IDL; эти схемы намеренно не переписываются.
