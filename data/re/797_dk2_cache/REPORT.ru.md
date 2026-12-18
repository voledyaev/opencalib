# DK2 classes: cache/hold/report на B120EQ16 и B122HR91

[English](REPORT.md) · Русский

## Содержательный результат

На **двух собственных factory references** выполнены **17376 native сценариев**: основная controlled-input матрица14496 (7248 на B120EQ16 и7248 наextended B122HR91) и отдельные2880 capacity/update сценариев сfactory source-selector1 (1440 наобраз). Варианты DK2 bytes: stock, только четыре own class3→0, полный существующий22-byte рецепт. В основной матрице capacity/update source-selector=0,hold=0/1,аClassZero оставляет исходный1, которыйclass0 path обходит; эти варианты не называются полным заводским runtime. У каждого исполняются собственные activation/capacity/update/hold/report-selection/serializer процедуры; исходные BIN и shared product/source/docs не менялись.

**Class0 в исследованном activation entry не очищает старые RAM-записи.** При current ROM class0 и ранее сохранённых cached class3/status bits запись может остаться выбранной и сериализоваться. Это не аппаратный DK2-off, не полный DTC transport и не утверждение об EEPROM/persistent fault memory.

Новые event/cache изменения и старые записи различаются:

- На class0 activation entry возвращаетr4=1 и обновляет recent-index byte, но в проверенныхN0/N1/N19 не создаёт/не обновляет target cache record и per-index state так, как stock class3. Return1 здесь не означает очистку записи или физическое подтверждение отключения.
- Stock class3 при контролируемых source/gate/capacity условиях создаёт record, делает snapshot и при допустимом victim реально исполняет удаление/compaction. Classes-only/full не выполняют эту target creation/update работу при тех же входах.
- Старая запись с cached class0 либо3, cached status/history и текущим ROM class0 остаётся отдельным объектом. Selection/serialization проверяются после настоящего class0 activation; ROM-class write сам по себе не удаляет её.
- Full hold-parent может затем очищать38-byte записи **по собственным cached class/state/counters и выбранным источникам**. При одинаковом RAM/input сценарии результат hold совпал для stock/classes-only/full. Это не обещание очистки через заданное время: расписание и происхождение входов неизвестны.

## Конкретные native serialized examples

Во всех примерах current ROM class0 (проверены отдельно classes-only иfull),cached class3,N=1,state-mask0, входной gate1. После activation и report-selection cacheCount остаётся1. Таблица содержит **actual шесть bytes памяти после native serializer**, а не transport frame и не результат внешнего диагностического прибора.

| Индекс DK2 | Cached status bits | mode аргумент | selected | actual serialized buffer |
|---:|---|---:|---:|---|
|15|report/status bits1+2|3|1|`01 41 00 00 00 00`|
|16|report/status bits1+2|3|1|`11 41 00 00 00 00`|
|19|report/status bits1+2|3|1|`04 22 00 00 00 00`|
|31|report/status bits1+2|3|1|`01 36 00 00 00 00`|
|15|bit2 set,bit1 clear|7|1|`01 41 00 00 00 00`|
|19|bit2 set,bit1 clear|7|0|`00 00 00 00 00 00`|

Результаты подтверждены на обоих образах; строки EXAMPLE сохранены в `*_native.json`. Index19 исключён изmode7 собственной exclusion table, **а не class0**. При этом запись остаётся вcache. Exclusion bytes различаются: EQ16 `[0,19,55,62]`, HR `[0,19,56,63]`; старые чужие адреса/таблицы не подставляются.

В коде selection требуется cached status.bit2;mode3 дополнительно требуетbit1,mode7 — отсутствиеbit1 и отсутствиеиндекса вexclusion table. Кодовое слово выбирается из собственного8-byte per-index table по приоритету state bits8/9/10, иначе четвёртое слово. Serializer пишет high byte/low byte трёх слов,FFFF переводит в00/00. Здесь словам не присваиваются новые физические DTC/OBD service значения, а данным — статус отправленного ответа.

## Собственные код и данные

Для каждого factory image измерен полный direct-call closure четырёх roots:

| Роль | B120EQ16 | B122HR91 |
|---|---|---|
|activation|448AA..44D34|46906..46D90|
|reply selection|463D0..46562|4842C..485BE|
|serializer|4658C..4660E|485E8..4866A|
|hold parent|A9B18..AA418|A9646..A9F46|
|class table base|B99FE|B99D9|
|14-byte class descriptors|B55D4|B56B6|
|report-word table|BC2FC|BC4D6|
|exclusion table|BC78A|BC970|
|reply list RAM|F1284|F12B2|
|copied record RAM|F12B0|F12DE|
|last serialized word RAM|F12D6|F1304|
|cache base/stride|F2D0C/38|F2D0C/38|
|cache count|F2923|F2923|
|incoming/service gate bit|FD64.10|FD64.11|

End addresses exclusive. В каждом closure **21 полная процедура/2115 CFG-инструкций**. Все bytes каждого function span покрыты достигнутыми CFG-инструкциями и сверены с собственным BIN; gaps/data не объявляются кодом. Инструкционная структура и размер каждой пары совпали. Callee ownership определяется собственными CALLS и их offsets внутри caller, поэтому одинаковые tiny stubs не выбираются по первому совпадению prefix.

Все sourceSHA, полные function boundaries/SHA и ROM guard0..B0000 записаны в `proof_manifest.json`; полная paired relocation/data evidence — `relocation_manifest.json`, собственные listings/callgraph — `*_cfg.json`. Whole factory SHA проверяется также внутри Ghidra native run. Это исследовательские guards, не изменение runtime product policy. Другие40 canonical профилей этим опытом не исследуются.

В перенесённой структуре различаются адресные operands и служебный FD64 bit10→11. Остальные opcode prefixes проверяются, каждый paired instruction занимает тот же relative offset. Direct branch/call targets, data-table pointers и собственные RAM aliases проверяются по own CFG. Содержимое class descriptors/snapshot/report/exclusion tables читается собственное. Адаптер не подменяет firmware code и не возвращает искусственные helper результаты.

IRAM snapshot aliases также выведены из собственных pointer descriptors: EQ16 F8A0/F85C/F85D соответствуют HR F80E/F7CA/F7CB. Descriptor addresses сохранены в manifest. Не сделан вывод о физическом назначении этих входов.

Сериализация получает отдельный инъецированный destination buffer: EQ16 F1301,HR F132F. HR buffer выбран вслед за перемещённым report block, с сохранением отсутствия перекрытия с copied-record иlast-word fields. Это адрес тестового буфера, не установленный ECU transport buffer.

## Матрица native сценариев

Основная controlled-input матрица на каждый образ:

| Модуль | Stock | Classes-only | Full22 | Всего |
|---|---:|---:|---:|---:|
|Capacity/create/evict|96|96|96|288|
|Existing-record update→selection→serialize|384|384|384|1152|
|Full hold parent→selection→serialize|1248|1248|1248|3744|
|Class0 activation→selection→serialize +report leaf|—|1032|1032|2064|
|Сценариев|1728|2760|2760|**7248**|

Целевые indices строго15/16/19/31, соответствующие четырём собственным DK2 class addresses. При каждом варианте накладываются либо4 class bytes, либо все22 собственного рецепта, только в памяти EmulatorHelper; исходные firmware files не записываются. В основной матрице дополнительный общий контроль source-selector B9AFA(EQ16)/B9AD9(HR) задаётся0 вcapacity/update и0/1 вhold; ClassZero оставляет исходный1, поскольку егоactivation class0 path не читает этот selector. Это отдельная неизменяемая DK2-рецептом калибровка;stock label означает stock DK2 bytes при тех же synthetic inputs/control profiles, а не полный factory runtime. Заводское значение source-selector равно1 в обоих образах; дополнительный factory-source1 контрольcapacity/update выполнен отдельно и прошёл.

**Capacity:** начальныйN19; target отсутствует, victim отсутствует/slot0/9/18; два argument profiles0/703; три RAM patterns0/FF/73*j+19. Исполняются actual victim selector, snapshot,notification/removal/compaction и activation return. При stock class3 и доступномvictim создаётся target и удаляется victim; class0 не создаёт target. Этот модуль заканчивается на activation return: новая capacity record не объявляется тем же непрерывным запуском, что report модулей ниже.

**Update:** одна matching cache record; active bit0=0/1,counter0/1/2/255,source0/1,argument0/703,три RAM patterns. Stock class3 исполняет own update/snapshot paths;class0 сохраняет cache/state кроме recent-index byte. Из получившейся реальной RAM без замены cached outputs исполняются mode3/mode7 selection и serializer.

**ClassZero:** N0/1;cached class0/3;все4 сочетания report/status bits1/2;все8 state masks;incoming gate0/1. Class0 activation исполняется полностью до финального RETS, затем mode1/3/7 selection и два serializer runs. Дополнительные8 случаев наvariant проверяют own class0/3 descriptor report-bit leaf при четырёх прежних flags words. Cached class0 здесь synthetic control; не утверждается, что stock activation естественно создаёт class0 record.

**Hold:** cached class0/3;source0/1/2;first-pass0/1;status.bit8=0/1;одна запись либоN20 с holes и сохранённой target slot0;два selector profiles;enabled/disabled main gate. Три live-state контекста: inactive+per-index bit1 clear,active+bit1 set,inactive+bit1 set. Counter profiles0/1/2/255,record byte1 до/на/выше own threshold. Enabled/disabled matrix запускает полный parent и весь собственный closure, затем реальные selection и serializers.

В этой hold matrix initial report flags1/2 установлены: mode7 выбранных записей не дал. Это **не отсутствиеmode7 в firmware**: отдельная ClassZero матрица покрывает старые bit1-clear records и даёт положительныйmode7 дляindex15 и exclusion для19.

У каждого образа и каждого ROM variant validated hold model насчитала1416 in-place record clear events и8568 выбранных mode3 words (суммы по многозаписным сценариям, не число различных ошибок/автомобилей). N остаётся прежним; очищаются38-byte slots и state bits0/12, без compaction в этих hold paths. Те же native RAM результаты получены приcurrentROMclasses3 и0: ветвь ориентируется на cached class.

В основной матрице на образ15936 selection invocations и13888 serializer invocations; отдельныйfactory этап добавляет2304 каждого вида. Serializer покрывает первые три слова prepared list, не весь возможный многозаписный transport payload.

## Отдельный factory source-selector1 контроль

В обоих BIN B9AFA(EQ16)/B9AD9(HR)=**1**. Исторические fullcache/update
пробы задают0; Program/file SHA до/после не превращают этот Emulator overlay
в неизменённый factory runtime. Поэтому отдельно исполнено ещё1440 сценариев
на каждый образ:96 capacity +384 update для каждого изтрёх DK2-byte variants.
**2880/2880 прошли**; новый hold повторно не запускался, поскольку основная
hold matrix уже покрываетselector0/1.

Исполняются те же собственные full routines; сохраняетсяfactory selector1,
а source/gate/cache inputs остаются явно контролируемыми. В creation при
source0 положительные class3 случаи получают counter+6=**3** из собственного
class descriptor+3, тогда как control-selector0 выбираетdescriptor+2=**2**.
Оба14-byte class3 descriptors побайтно равны
`0102020302030103280328281e00`; разница2/3 относится к cache-record counter,
а не к отдельному DK2 application counter threshold из предыдущего отчёта.
Classes-only/full class0 всё так же обходят создание/обновление; старые
matching записи и их selection/serialization проверены update-chain.
Это добавляет проверку фактического selector byte, но не доказывает реальные
source states илиcaller schedule.

Результаты: `*_factory_native.json` и `factory_source_manifest.json`.
Полный итог на образ8688 сценариев; на два17376. Отборов на образ18240,
serializer invocations16192, включая оба source-profile этапа.

## Guard scope и границы доказательства

- Capacity/update/hold сравнивают все32KB XRAM F0000..F7FFF с независимой host expected model; ClassZero сравнивает16KB F0000..F3FFF, где находятся проверяемые cache/state/report buffers. Не заявляется полный guard остальных16KB дляClassZero.
- Проверяются caller r0 и указанные preserved registers, own service-gate word; hold отдельно проверяет восстановление DPP0. Startup DPP0..3=2E/2F/3C/3 исполняются и проверяются. Memory callbacks читают фактические DPP SFR, включая временный DPP0=3D внутри hold.
- CALLS/RETS соединяются явными проверяемыми PC bridges с фактическими encoded targets. Не моделируются hardware call stack, interrupts, настоящий scheduler и транспортная периферия. Final top-level RETS не исполняется.
- Source Program и файлы остаются исходными, но Emulator memory содержит DK2 recipe bytes, source-selector и IRAM/XRAM/stack input overlays. Эти три понятия не смешиваются; неизменность Emulator ROM не заявляется.
- Все source/input/history states задаются синтетически. Предыдущая работа по DK2 app paths показывает separate window/counter/FD52 effects; этот опыт **не замыкает непрерывный путь от18 app bytes через все real callers доcache/report**. При сравнении вариантов входы cache/hold одинаковы намеренно.
- Никакой аппаратной очистки EEPROM, фактического DTC на диагностическом приборе или физического DK2-off не установлено. Source/state origins, runtime-DPP caller и реальная периодичность hold неизвестны.
- Положительные результаты ограничены ровно двумя factory sourceSHA и собственными measured addresses/conditions. Не переносить на остальные профили только по имени или partial helper equality.

## Воспроизводимость и разобранный prototype failure

```sh
uv run python tools/verify_797_dk2_cache.py --measure --native
```

`--measure` делает изолированный read-only Ghidra import и CFG двух собственных closures; `--native` выполняет основную и отдельнуюfactory-source1 matrices. `--factory-only` повторяет только узкийfactory этап. Без флагов заново сверяются own code bytes/addresses и summaries сохранённых successful native runs. Требуются ignored factory BIN и уже существующая локальная исправленная C166 Ghidra; установка не менялась. Дисковые SHA после опыта совпадают с входными.

Первый HR ClassZero expected-model adapter оставил bare offset1285 дляlow byte report word, когда high byte уже был relocated1284→12B2. Это давало expected-RAM mismatch вpendingmode7; native selection predicate не менялся. Исправление использует R(1285)→12B3 и статически запрещает unclassified absolute RAM array indices. Отрицательный artifact сохранён как `B122HR91_prototype_failure.json`, с явной классификацией ошибки model adapter; не объявляется firmware/hardware anomaly. Основная матрица двух образов повторена после исправления и прошла. В factory дополнении также исправлен старый terminal input invariant, который ещё ожидалsource-selector0 вместо выбранного1; native RAM/selection модель не менялась. Этот prototype failure сохранён отдельно, а2880 новых factory сценариев после исправления прошли.

Подтверждение математических checksum profiles, их reference status, product trust и DB recipes не меняется. КС memory-only recipe overlay в этом probe не пересчитывается; checksum/runtime acceptance ECU этим запуском не проверяется. У обоих входных references штатные48 sums совпадают; никакие остальные checksum-mismatch profiles сюда не добавлялись.
