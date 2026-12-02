# Примеры libdnsp: C++17 и Qt 5/6

Это **обычные внешние потребители установленной C-библиотеки**. Они не требуют
заголовков Samba, Qt-типов в публичном API или включения исходников libdnsp
в приложение. `dnsp_raii.hpp` — учебная C++-обёртка, не новый установленный API.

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

