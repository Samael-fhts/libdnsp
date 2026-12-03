# Заимствованные файлы Samba

## Вариант IDL с headerhelper: Samba 4.22.11-alt4, ALT p11

- Репозиторий: <https://git.altlinux.org/gears/s/samba.git>
- Исходный ref: `v4.22.11-alt4`
- Зафиксированный объект: `27e73a469d7b9cfc3b80c6984e9ab0bf4adf9497`
- Package commit: `e5f00221b0158f13b819964d84a6515454eed595`

IDL из таблицы ниже скопированы без изменения содержимого. Оригинальные уведомления
сохранены; основной текст GPLv3 Samba находится в корневом `LICENSE.md`.

| Локальный файл | Путь в Samba | SHA256 |
|---|---|---|
| `idl/4.22/idl_types.h` | `librpc/idl/idl_types.h` | `43c86a61eda1e8e2cabdb713e2aee159790d49207b0487828f632206cc994f89` |
| `idl/4.22/misc.idl` | `librpc/idl/misc.idl` | `cddb591e9ae751c9500154b542b1221be44d228f966e5874f373d59621eaf63b` |
| `idl/4.22/dnsp.idl` | `librpc/idl/dnsp.idl` | `03e3c8531c39494bd0a087d520f3e2875ad612eef4e0d9cd234e5bc98a914485` |
| `idl/4.22/dnsserver.idl` | `librpc/idl/dnsserver.idl` | `9be3ec59e518029504c8688cbc706eb66ff3942ec75ab609e03bf085e28f85c1` |
| `ndr/ndr_dnsp.h` | `librpc/ndr/ndr_dnsp.h` | `6ce6e3e219c553124ff0f644d9efac7ab45dca6da8e7ba550afe624cd1aab282` |
| `ndr/ndr_dnsserver.h` | `librpc/ndr/ndr_dnsserver.h` | `08f970755b9c1141c76c873c64e012bf16afd56e6561b90af9395179a337d0c4` |

Для двух helper-заголовков в таблице приведены SHA256 **исходных файлов**:
локально добавлено включение build-only адаптера `dnsp_ndr_compat.h` и тип
аргумента `ndr_flags_type` заменён на `dnsp_ndr_flags_type`. Остальные объявления,
лицензия и уведомления сохранены.

## Вариант IDL для Samba 4.19–4.20: upstream Samba 4.19.9

- Репозиторий: <https://github.com/samba-team/samba>.
- Tag: `samba-4.19.9`.
- Commit: `7eabe40bfe551ae5fba043e6ca7ca529593a61de`.
- Четыре файла скопированы без изменений из `librpc/idl/`.

| Локальный файл | SHA256 |
|---|---|
| `idl/4.19/dnsp.idl` | `167aaa7ecc4ebada2ad1c71f2bd859d52257a097cc6c15c9417ca1a962e1c049` |
| `idl/4.19/dnsserver.idl` | `9be3ec59e518029504c8688cbc706eb66ff3942ec75ab609e03bf085e28f85c1` |
| `idl/4.19/misc.idl` | `d3244ca01a0cc40ed7fdd64969db78bbcdd4959b83e53f638915a366810ff1c8` |
| `idl/4.19/idl_types.h` | `83401e8040e8530dd913efe3dfb42c8bc4ab50291b752a41a8a7f24cbfd89a87` |

Три `.idl` совпадают с вариантом 4.21. Отличается `idl_types.h`: в версии 4.19
нет `STR_NO_EMBEDDED_NUL` и `secret_u16string`. Каталог сохранён отдельно,
чтобы ранний вариант был полным снимком своей версии, без смешения файлов.

## Вариант IDL без headerhelper: upstream Samba 4.21.10

- Репозиторий: <https://github.com/samba-team/samba>
- Tag: `samba-4.21.10`.
- Commit: `63a935cbc8fd6a30949bf48ba957f7f97a80ab57`.
- Все четыре файла импортированы без изменения содержимого из `librpc/idl/`.

| Локальный файл | SHA256 |
|---|---|
| `idl/4.21/dnsp.idl` | `167aaa7ecc4ebada2ad1c71f2bd859d52257a097cc6c15c9417ca1a962e1c049` |
| `idl/4.21/dnsserver.idl` | `9be3ec59e518029504c8688cbc706eb66ff3942ec75ab609e03bf085e28f85c1` |
| `idl/4.21/misc.idl` | `d3244ca01a0cc40ed7fdd64969db78bbcdd4959b83e53f638915a366810ff1c8` |
| `idl/4.21/idl_types.h` | `43c86a61eda1e8e2cabdb713e2aee159790d49207b0487828f632206cc994f89` |

Между 4.21 и 4.22 `dnsserver.idl` и `idl_types.h` совпадают; `dnsp.idl`
отличается только `headerhelper`. В `misc.idl` также отличается наличие
`KRB5_EDATA_NTSTATUS`, поэтому ранний вариант сохранён целиком, а не получен
удалением одной строки из нового.

## Рукописные обработчики и внутренние объявления

`ndr/ndr_dnsserver.c` заимствован из upstream Samba **4.22.11**,
`librpc/ndr/ndr_dnsserver.c`, tag `samba-4.22.11`, commit
`2750ed68433690b5f72c54ae54226e89ee1b9d74`. Включения адаптированы к публичному
SDK и локальным generated-заголовкам; форматирование — к стилю проекта.
Тип аргумента NDR-флагов адаптирован к выбранному SDK через
`dnsp_ndr_flags_type` (`int` для раннего SDK, `ndr_flags_type` при его наличии).
SHA256 исходного upstream-файла:
`481ce7783fdf229be45ddf95f32df1ecc38b698edd5eea91d4eca5263b24aec8`.
Алгоритмы кодирования/разбора не изменены; лицензия и исходные уведомления
сохранены. Эти четыре функции разбирают массив узлов и строки TXT до конца
ограниченного NDR-буфера: PIDL намеренно не генерирует их реализации.

Прямой зависимости от `libndr-samba-private-samba.so` больше нет. Остальные
DNSP helpers предоставляет публичная `ndr_nbt`. Публичные библиотеки Samba
могут сами зависеть от приватных библиотек; это не устранение всех транзитивных
зависимостей или всех внутренних контрактов Samba.

`composite.h` содержит необходимую раскладку `composite_context` из
`source4/libcli/composite/composite.h` того же зафиксированного объекта Samba.
Зависимости адаптированы к SDK, неиспользуемые объявления опущены. Она нужна
для ожидания асинхронного подключения с собственным тайм-аутом; публичный SDK
объявляет connect send/recv, но не устанавливает раскладку composite context.
Файл используется только внутри libdnsp и не устанавливается потребителю.

## Генерация

IDL выбирается CMake по версии **установленного SDK**, не DC: 4.19–4.20 —
вариант 4.19, 4.21 — вариант 4.21, ≥ 4.22 — вариант 4.22. SDK до 4.19 отклоняются.
Для сравнения допускается `DNSP_IDL_VARIANT=4.19|4.21|4.22`; по умолчанию `AUTO`.
Исходники генерируются
автоматически в `<build>/generated/gen_ndr/` и не входят в Git. Входные IDL
всегда локальные; загрузок при конфигурации/сборке нет.

PIDL должен понимать выбранный IDL и использовать собственные Perl-модули.
Новый вариант содержит `headerhelper` и требует PIDL ≥ 4.22. Путь задаётся
`PIDL_EXECUTABLE`, иначе используется PATH. Внутреннее `pidl --version` (0.02)
не является номером Samba. При каждой конфигурации CMake проверяет генерацию
обоих выбранных IDL тем же скриптом в отдельном каталоге
`<build>/CMakeFiles/pidl-check/`. Несовместимый генератор или неработающие
Perl-модули останавливают конфигурацию без автоматического выбора старого IDL;
журнал проверки находится в `output.log` этого каталога.

Для проверок нового варианта использован ранее
проверенный `samba-pidl-4.22.11-alt4.noarch.rpm`, SHA256
`7706915d5949ee147cbd1e93034dc7ee663cabaa90eb4ef38edfa575b675a034`, ключ ALT
`925E1FF4`; варианта 4.21 — системный PIDL 4.21.9-alt4.p11.1;
варианта 4.19 — upstream PIDL 4.19.9 и 4.20.8 с собственными Perl-модулями.

- `dnsp.idl`: `--header --ndr-parser`;
- `dnsserver.idl`: `--header --ndr-parser --client`;
- `misc.idl` — импорт, его общие NDR-типы/кодеки предоставляет SDK Samba.

После PIDL `cmake/GenerateNdr.cmake` нормализует пути включения:

- локальные `"gen_ndr/..."` → `<gen_ndr/...>`;
- `"../librpc/ndr/ndr_*.h"` → `<samba/ndr/ndr_*.h>`;
- `"lib/util/time.h"` и `"lib/util/data_blob.h"` → `<util/...>`.

При сборке также согласуется C-тип параметра `ndr_flags` в generated-файлах
с SDK (`int` либо `ndr_flags_type`), без изменения сетевого представления.
Эта адаптация не меняет протокольные типы или алгоритмы NDR. При обновлении
нужно согласованно обновить версию IDL, helper-заголовки, PIDL, зависимости
сборки и контрольные суммы. Сгенерированные файлы при этом пересоздаются в build.
