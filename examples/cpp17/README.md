# Примеры libdnsp: C++17 и Qt 5/6

Это **обычные внешние потребители установленной C-библиотеки**. Они не требуют
заголовков Samba, Qt-типов в публичном API или включения исходников libdnsp
в приложение. `dnsp_raii.hpp` — учебная C++-обёртка, не новый установленный API.

## С чего начать

| Файл | Что показывает | Доступ к DC / запись |
|---|---|---|
| `local_records.cpp` | Создание всех семи записываемых типов RR, deep copy, move, view, локальное изменение TTL и исключения | Нет / нет |
| `read_dns.cpp` | Клиент, список зон, свойства зоны, дети узла, записи; сохранение данных после закрытия клиента | Чтение / нет |
| `write_dns.cpp` | Создание новой зоны, add/read/update TTL/update data/rename/delete записей, удаление зоны | Только с `--write`, в новой `*.invalid` зоне |
| **`qt_local_records.cpp`** | **Qt**-значения, RAII-запись, независимая копия для UI, точные байты TXT | Нет / нет |
| **`qt_read_dns.cpp`** | То же чтение через **QtConcurrent**, возврат Qt-значений в основной поток | Чтение / нет |
| **`qt_values.hpp`** | **Qt**-адаптация: `QString`, `QList`, `QByteArray`; значения без borrowed pointers | Сам по себе ничего не выполняет |
| `dnsp_raii.hpp` | RAII-классы, общие для обычного C++ и Qt-примера | Соединение/запросы только при явном вызове |
| `record_output.hpp` | Вывод всех девяти читаемых типов RR, включая read-only NS/SOA | Нет |

Сначала прочитайте и запустите `local_records.cpp`, затем `read_dns.cpp`.
Для приложения на Qt начните с **`qt_read_dns.cpp`**, не переносите синхронные
вызовы из обычного примера в UI-поток.

## Сборка без Qt

Из корня репозитория, после сборки самой библиотеки:

```sh
# Install into a private prefix; the system /usr is not modified.
cmake --install build/local --prefix "$PWD/build/cpp17-prefix"

cmake -S examples/cpp17 -B build/cpp17 \
    -DCMAKE_PREFIX_PATH="$PWD/build/cpp17-prefix" \
    -DCMAKE_BUILD_TYPE=Debug
cmake --build build/cpp17 --parallel

./build/cpp17/dnsp_cpp17_local_records
```

Если библиотека уже установлена из пакета `libdnsp-devel`, отдельная установка
и `CMAKE_PREFIX_PATH` не нужны. Нужны C++17-компилятор и CMake ≥ 3.20.
Для **сборки самой библиотеки**, в отличие от этих примеров, нужны Samba SDK
и совместимый PIDL; см. [TESTING.md](../../TESTING.md). При несовпадающих версиях
SDK/PIDL укажите `-DPIDL_EXECUTABLE=/path/to/matching/pidl` при её конфигурации.

## Сборка Qt-примера

Qt — **необязательная зависимость только примера**. Включение флага не меняет
библиотеку и не требует QtWidgets, QML, `moc` или дополнительных CTest-тестов.

```sh
cmake -S examples/cpp17 -B build/cpp17-qt6 \
    -DCMAKE_PREFIX_PATH="$PWD/build/cpp17-prefix" \
    -DDNSP_EXAMPLES_BUILD_QT=ON -DDNSP_EXAMPLES_QT_MAJOR=6
cmake --build build/cpp17-qt6 --parallel
```

Для Qt 5 используйте отдельный build-каталог и `-DDNSP_EXAMPLES_QT_MAJOR=5`.
Нужны development-пакеты QtCore и QtConcurrent выбранной версии.
Обычные C++-примеры при этом тоже собираются. Имя Qt-программы:
**`dnsp_qt_read_dns`**. Для начала можно без DC запустить
**`dnsp_qt_local_records`** из того же build-каталога.

## Запуск чтения

Сначала получите билет отдельно от приложения. Пример не принимает пароль,
не вызывает `kinit` самостоятельно и не использует неявный default-кэш:

```sh
# XDG_RUNTIME_DIR must point to your private runtime directory.
CCACHE="FILE:${XDG_RUNTIME_DIR:?}/libdnsp-example-$$.ccache"
kinit -c "$CCACHE" user@EXAMPLE.ORG

./build/cpp17/dnsp_cpp17_read_dns dc.example.org "$CCACHE" example.org @
./build/cpp17-qt6/dnsp_qt_read_dns dc.example.org "$CCACHE" example.org @

# Run this even if the example fails.
kdestroy -c "$CCACHE"
```

Аргументы: **DC**, **имя ccache**, **зона**, **owner/родитель**. `@` — вершина
зоны; `www` — относительное имя; `www.example.org.` — абсолютное имя внутри
зоны. `list_nodes()` читает непосредственных детей, `list_records()` — только
собственные записи выбранного owner. Это не рекурсивный обход всего DNS.
Отсутствующий owner — ошибка, существующий без подходящих записей — пустой
результат. При фильтре ALL неизвестный декодеру RR не пропускается молча.

DNS-имена должны быть ASCII/IDNA A-labels. Преобразование `QString` в UTF-8
само по себе **не выполняет IDNA-кодирование**: для интернациональных DNS-имён
предварительно получите A-label, например средствами `QUrl::toAce`, учитывая
различие между DNS-именем и специальным owner `@`/service labels.

## Какие классы чем владеют

| Класс | Что освобождается автоматически | Что НЕ происходит в деструкторе |
|---|---|---|
| `Client` | Соединение и его внутренние ресурсы через `dnsp_client_close` | Не удаляет зоны/записи и не уничтожает Kerberos-кэш |
| `Zone` | Снимок свойств через `dnsp_zone_free` | Не удаляет зону на DC |
| `ZoneList` | Список зон через `dnsp_zone_list_free` | Не удаляет зоны на DC |
| `NodeList` | Список узлов через `dnsp_node_list_free` | Не удаляет узлы на DC |
| `Record` | Самостоятельная локальная запись через `dnsp_record_free` | Не удаляет и не обновляет запись на DC |
| `RecordList` | Список и принадлежащие ему записи через `dnsp_record_list_free` | Не удаляет записи на DC |

Классы с `unique_ptr` нельзя копировать. Снимки и `Record` можно перемещать;
после перемещения используйте новый объект, не moved-from источник.
`Client` дополнительно запрещает перемещение: открытие, RPC и закрытие должны
выполняться в одном потоке, без перекрывающихся вызовов.

Важное отличие учебной обёртки от C API:

- `Zone::info()`, `ZoneList::at()`, `NodeList::at()` возвращают **свои строки**
  (`std::string`), не C-view со сроком жизни списка.
- `RecordList::at()` возвращает **независимую глубокую копию Record**. Это
  требует выделения памяти, зато запись переживает уничтожение списка.
  В C API `dnsp_record_list_get()` возвращает borrowed const pointer!
- `Record::clone()` — явное глубокое копирование. Перемещение через `std::move`
  только передаёт владение существующим объектом.
- `Record::view()` всё ещё возвращает **borrowed C-view**. Его указатели живут
  до уничтожения записи или успешного `Record::set()`. Копирование view не
  копирует его строки. Вызов `Record::a("192.0.2.1").view()` запрещён, чтобы
  не получить указатели на немедленно уничтоженный временный объект.
- Методы `native_handle()` нужны только для совместимости с C API: это
  borrowed const pointers, не передача владения. Не вызывайте для них `free()`.

Поэтому здесь безопасно:

```cpp
auto saved = [&] {
    dnsp_example::Client client(server, ccache);
    auto records = client.list_records("example.org", "www", DNSP_TYPE_A);
    return records.at(0); // Deep copy; at(0) throws Error if the list is empty.
}();
// Both client and records are destroyed. saved remains a complete local record.
```

## Создать локальную запись != записать на сервер

```cpp
auto address = dnsp_example::Record::a("192.0.2.10", 300); // In memory only so far.
client.add_record("example.org", "host", address);       // Now perform an RPC write.

auto changed = address.view();
changed.ttl_seconds = 600;
address.set(changed); // Changes only the local Record, not DNS on the DC!

client.update_ttl("example.org", "host", address, 600);   // A separate server operation.
```

TTL всегда в **секундах**; ноль — настоящее значение, не «выбрать default».
Зона и owner не являются частью `Record`: один объект описывает только тип,
TTL и RDATA. Имена в RDATA (CNAME/PTR/NS target, MX exchange, SRV target)
абсолютные: `"mail"` не превратится автоматически в `"mail.example.org."`.
Для получения свежего серверного значения повторите `list_records()` — старые
снимки не обновляются после записи. NS/SOA читаются и представлены в модели,
но их серверное редактирование пока возвращает NOT_SUPPORTED.

## Ошибки и составные операции

Обычные методы бросают `dnsp_example::Error`. `what()` подходит для журнала,
а для решения «что делать» используйте `error.detail().code`. Полные
`source`, `native_code`, `message` сохраняются. Ресурсы освобождаются и при
исключении, но сетевые изменения **не откатываются**.

`create_zone()`, `rename_record()` и `create_address_ptr()` намеренно
возвращают родные отчёты шагов и заполняют отдельный `dnsp_error`. Они
**не бросают Error по общему статусу**, чтобы не скрыть частичный успех:

```cpp
dnsp_error error{};
const auto result = client.rename_record("example.org", "old", "new", address, error);
// Save/display result.add_new and result.delete_old first.
if (error.code != DNSP_OK) {
    // FAILED, SUCCEEDED, NOT_STARTED and OUTCOME_UNKNOWN are distinct states.
    // Decide whether to read back the DC state and offer recovery to the user.
}
```

Аналогично можно создать A/AAAA + PTR:

```cpp
dnsp_error error{};
const auto result = client.create_address_ptr("example.org", "host", address, error);
// Handle result.address and result.ptr SEPARATELY.
// No reverse_zone was specified: select the most specific existing zone.
// To select one explicitly, pass std::optional<std::string> as the last argument.
```

Обе зоны должны существовать на выбранном DC. PTR получает абсолютное имя
owner адресной записи и её TTL. Если PTR не создалась, адресная запись может
остаться. OUTCOME_UNKNOWN нельзя безусловно повторять: сначала сверяйте DC.
RAII отвечает за ресурсы, **не за транзакционность DNS**.

## Записывающий пример — только новая демонстрационная зона

```sh
./build/cpp17/dnsp_cpp17_write_dns dc.example.org "$CCACHE" \
    "cpp17-demo-$(date +%s).invalid" --write
```

Нужны полномочия создания/удаления зон на тестовом DC. Флаг `--write`
обязателен; без него даже подключения нет. Программа отказывается использовать
существующую зону и принимает только имя ниже `.invalid`.

При полном успехе зона явно удаляется. При ошибке демонстрация **останавливается
без автоматических повторов и DNS-cleanup**: новая зона/часть записей могут
остаться. Имя выводится для ручной проверки. Это намеренный пример того, что
нельзя прятать непроверенные сетевые удаления в деструкторы, особенно после
OUTCOME_UNKNOWN. Проверка отсутствия зоны перед созданием не блокирует гонки;
используйте действительно уникальное имя в контролируемой тестовой среде.

## Что важно именно для Qt

`qt_read_dns.cpp` использует `QCoreApplication`, но схема такая же для Widgets:

1. В основном потоке копируются входные `QString` в задачу `QtConcurrent::run`.
2. **Внутри worker** создаётся `Client`, выполняются все RPC и уничтожаются
   клиент, списки и записи. `Client` не переносится из UI в worker и обратно.
3. До уничтожения ресурсов результат преобразуется в собственные Qt-значения.
   Для TXT сохраняются **точные QByteArray**, без ошибочной UTF-8-конвертации.
4. `QFutureWatcher::finished` доставляет результат в основной поток. Здесь
   можно обновлять модель/виджеты; borrowed pointers через границу потока нет.

`qt_values.hpp` также показывает обратное преобразование:

```cpp
auto record = dnsp_example::qt::address_record(QStringLiteral("192.0.2.10"), 300);
auto text = dnsp_example::qt::txt_record({QByteArray("one"), QByteArray("two")});
```

Это локальные объекты, не скрытые RPC. Для AAAA/MX/SRV/CNAME/PTR можно вызвать
соответствующие фабрики `Record`, преобразовав строковые аргументы через
`dnsp_example::qt::utf8()`; данные глубоко копируются до возврата фабрики.
Пустые части TXT допустимы, embedded NUL — нет: библиотека явно отклоняет их.

В реальном GUI управляйте временем жизни worker/watcher при закрытии окна:
не захватывайте уничтожаемые виджеты по ссылке. `QFuture::cancel()` **не является
отменой DNS RPC**, а уничтожение окна не разрешает закрывать Client из другого
потока. В примере event loop завершается только после завершения worker.
