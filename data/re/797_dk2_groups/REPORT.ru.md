# 797 DK2: собственные существующие рецепты и native группы

[English](REPORT.md) · Русский

## Результат

**40 существующих22-byte DK2-рецептов из42 canonical word-профилей** побайтно совпадают со своими factory references; все18 приложенческих bytes привязаны к собственным consumer paths, четыре class bytes — к собственному indexed class load. **17 native представителей:13308 случаев прошли**. Это подтверждает сырые изменения исследованных путей при заданных входах/DPP, а не физическое отключение ДК2/катализатора на автомобиле.

B126ES01 иB126ER02 не имеют DK2-рецепта в существующей DB. Рецепт им не создан и не перенесён по аналогии.37 рецептов используют обычный198-byte selector, три — отдельный расширенный218-byte вариант: **B122HR91,22YC041S,22YB072S**.

Shared source/build_db/core/catalogues/docs/trust и исходные BIN не менялись. Сформированы только отдельные research tools/artifacts.

## Краткая интерпретация для пользователя

Общее для всех40, в проверенных участках кода:

- Четыре собственных диагностических class bytes читаются как3 в stock и0 в classes-only/full. Проверено именно чтение классов, а не полный DTC/cache/transport pipeline и не физическое отключение датчика.
- Два собственных массиваu8[8] становятся lower0 иupper255. При корректной Q8-координате от своего writer проверка `lower<=sample<=upper` даёт RAM-bit5=1. Физическая роль этого бита неизвестна; его связь с входным bit5 selector не установлена.
- Порог счётчика меняется3→2. Когда active=1 и прежний первый флаг0, переход первого флага наступает на третьем вызове вместо четвёртого. При active=0 счётчик/флаг сбрасываются; уже установленный sticky-флаг сохраняется при active. Это изменение условного момента перехода, не принудительное обнуление.
- Дополнительный порог меняется48→56 либо60→56. Эффект зависит от собственного factory selector и overrides, как в таблице ниже. Физические единицы порога и период вызова не установлены.
- Classes-only совпадает со stock по проверенным приложенческим RAM/SFR выходам при одинаковых инъецированных входах. Это не означает равенства полной диагностики.

**Ни для одного профиля здесь не подтверждено физическое DK2-off.** Runtime-контекст DPP вызывающего кода, источник входных флагов и аппаратный downstream остаются неизвестными. Не повышать trust на основании этого отчёта.

В колонке эффекта описан дополнительный strict-less predicate `input<threshold`. Для selected-ветви он участвует только при её gate и без override. Для bypass-ветви указанный byte в измеренном factory-пути не читается; это не доказательство отсутствия других потребителей.

| Профиль | Factory selector (raw) | Собственный порог | Условный эффект полного набора | Вариант |
|---|---:|---|---|---|
|B120EQ16|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B103EQ12|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B104DQ17|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B174DT07|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B174DT06|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B174DT05|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B174CT04|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B103ER12|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B104DR17|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B120ER16|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B174DR03|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B173DR01|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B105DR10|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B109DR02|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B173CR03|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B174CR03|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B114ER17|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B119DR02|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B120ER19|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B114ER18|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B121ER17|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B119DQ01|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B122HR01|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B105DQ09|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B108DQ09|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B105DR09|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B108DR09|0|B1D40: 60→56|Обход порога в factory-пути; его 60→56 здесь не влияет|ordinary198|
|B122HR91|3|B1DC9: 48→56|В выбранной ветви расширяет условие на raw48..55|extended218|
|22YC041S|3|B1DCA: 48→56|В выбранной ветви расширяет условие на raw48..55|extended218|
|B102CR06|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B101CR01|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B101CR02|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B104CR01|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B104CR02|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B103CU03|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|22YB072S|3|B1DC9: 48→56|В выбранной ветви расширяет условие на raw48..55|extended218|
|B120ER17|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B133ER17|0|B1D40: 48→56|Обход порога в factory-пути; его 48→56 здесь не влияет|ordinary198|
|B11KSS01|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|
|B13KSS02|1|B1D40: 60→56|В выбранной ветви сужает условие: raw56..59 перестают проходить|ordinary198|

Итого23 профиля обходят этот порог при factory selector.bit0=0;17 выбирают пороговую ветвь при bit0=1. Из последних14 имеют60→56 (сужение), три extended имеют48→56 (расширение). Во всех40:22 исходных byte edits совпали; точных пересечений адресов с другими существующими рецептами не найдено. Это не исключает взаимодействий через общие RAM inputs/controller. Три известных несовпадения ADS не исправлялись и не относятся к данным DK2-byte edits.

## Собственные привязки и группировка

`inventory.json`/`recipe_manifest.json` содержат sourceSHA, исходный checksum-reference status, все22 адреса/stock/off, собственную class table base, индексы15/16/19/31, ось и её bytes, own writer/window/selector/history/class-load entries, полные helper границы/SHA, все decoded operands и ROM guard0..B0000. Factory selector и stock threshold входят в ownership native-группы; profile с другим selector не получает ложную интерпретацию EQ16 bypass.

Проверяются все неизменные opcode/branch bytes typed slices, все variable operands и совпадение opcode при извлечении каждого слова. Слоты counter/threshold и массивы lower/upper связаны именно с собственными DB edits; input/output RAM и CALL targets проверяются самостоятельно. Полные56-byte axis helper и38-byte u8 lookup helper найдены ровно по одному разу в каждом из40 образов и побайтно равны измеренным телам EQ16.

Внутри каждой группы совпадают все полные consumer slices, полные helpers, точные invocation parameters, factory selector value и исходный дополнительный threshold. Штатные window arrays могут отличаться; они сохраняются собственными22 stock-byte records/sourceSHA. Native stock case относится к представителю, остальные профили получают ограниченный перенос по полному коду/операндам, а не утверждение, будто каждый factory image исполнялся отдельно.

| Native представитель | Членов | Случаев | Профили |
|---|---:|---:|---|
|B120EQ16|3|732|B120EQ16, B103EQ12, B104DQ17|
|B174DT07|4|732|B174DT07, B174DT06, B174DT05, B174CT04|
|B103ER12|3|732|B103ER12, B104DR17, B120ER16|
|B174DR03|4|732|B174DR03, B173DR01, B105DR10, B109DR02|
|B173CR03|2|732|B173CR03, B174CR03|
|B114ER17|5|732|B114ER17, B119DR02, B120ER19, B114ER18, B121ER17|
|B119DQ01|2|732|B119DQ01, B122HR01|
|B105DQ09|2|732|B105DQ09, B108DQ09|
|B105DR09|2|732|B105DR09, B108DR09|
|B122HR91|1|1020|B122HR91|
|22YC041S|1|1020|22YC041S|
|B102CR06|2|732|B102CR06, B101CR01|
|B101CR02|3|732|B101CR02, B104CR01, B104CR02|
|B103CU03|1|732|B103CU03|
|22YB072S|1|1020|22YB072S|
|B120ER17|2|732|B120ER17, B133ER17|
|B11KSS01|2|732|B11KSS01, B13KSS02|


37 ordinary profiles покрыты14 native представителями; три extended — тремя собственными. Scope ограничен40 существующими рецептами; два recipe-absent профиля перечислены отдельно.

## CFG и границы byte evidence

Измерены полные helper CFG: EQ16 axis21E06..21E3E (56bytes,25instr,один RETS), lookup2291A..22940 (38bytes,18instr,один RETS). В каждом native representative CFG выгружается снова по собственным адресам, каждая инструкция сверяется с BIN.

Также построены ограниченные CFG own slices: writer16bytes/4instr, window62bytes/17instr, history26bytes/8instr, class-load10bytes/3instr; selector198bytes/60instr либо218bytes/66instr. Все исходящие edges проверяются на явные границы, indirect flow запрещён. Всего **2313 byte-checked CFG-инструкций**. Это статически достигнутые инструкции CFG; не утверждение, что каждый alternative branch исполнен каждым native вариантом. Factory selector не подменяется для якобы stock case.

В каждом selector span есть **восемь байтов, не достигнутых из исследуемого entry**: EQ16 3C92C..3C933; HR reference3E68A..3E691. Они сохраняются в полном SHA и учитываются как bytes, но не считаются CFG-инструкциями. Это не глобальное доказательство их недостижимости из иных enclosing-function входов. Полный enclosing caller не исследован.

## Две отдельные композиции и история состояния

Первый путь: свой IRAM raw input → собственный writer/full axis helper → Q8 RAM coordinate → два own lookup CALLS над lower/upper → inclusive window RAM-bit5. Осьcount8, монотонная, индекс ограничен0..7; последняя точка имеетfraction0. Все18 application bytes имеют привязку к этому пути либо selector/counter ниже.

Второй путь: own factory selector → active state bit3 → u8 counter → два own SFR flags → OR-history через EXTP3D. Для ordinary:

```text
active = state.bit7 || gate_word.bit0
         || (state.bit5 && ((factory_selector & 1)==0 || thermal < threshold))
```

Для extended:

```text
active = extra_state.bit3 || state.bit7 || gate_word.bit0
         || (extra_state.bit5 && ((factory_selector & 1)==0 || thermal < threshold))
```

У extended перед selector есть отдельный52-byte участок, включающий ещё один hysteresis. Он не включён в непрерывную native композицию: extra_state.bit3/.5 задаются явно как входы. Их источник и реальная достижимость сочетаний не объявляются подтверждёнными.

При inactive counter и первый флаг очищаются. При active иcounter<threshold counter увеличивается, прежний первый флаг сохраняется; иначе первый флаг устанавливается. Второй флаг=active&&!first. История OR-пополняется bit0 при первом флаге1, bit1 при0; прежние bits не снимаются.12 последовательных шагов каждой группы используют возвращённые native counter/flag/history предыдущего шага и исполняют настоящий history slice; downstream output не заменяется независимым synthetic flag.

У обычных профилей SFR outputs FD52.0/FD52.1. B122HR91 и22YB072S используют **FD52.1/FD52.2**, 22YC041S — **FD52.4/FD52.5**. Logical state и history addresses также собственные; точные поля находятся в decoded manifest. Window bit5 и selector input bit5 — разные ячейки. Связь между ними здесь не инъецируется и не предполагается.

## Native matrix

| Проверка | Случаев |
|---|---:|
| Четыре own indexed class loads ×stock/classes-only/full |204|
| Writer+две интерполяции+inclusive RAM bit, три ROM variants |6630|
| Factory selector+counter+own flags+history |5760|
| Прямой thermal-branch control, границы/соседи own stock/off threshold иoverrides |510|
| Четыре последовательных шага ×три variants ×17 |204|
| Всего |**13308**|

Window matrix каждой группы покрывает восемь узлов, три промежуточные координаты и два clamp inputs;0/255 и точки ниже/внутри/выше stock window; оба prior window bits. Independent host model проверяет Q8 нормализацию, signed-difference/floor interpolation и inclusive predicate. Factory matrix покрывает все8 комбинаций трёх gates у ordinary и16 комбинаций четырёх gates уextended, counter0/2/3, оба prior first flags и history0/3, все три ROM variants. Direct controls дополнительно проверяют собственные stock/off пороги и ±1,0/255, два override-пути.

Для каждого native case сравниваются все32KB XRAM F0000..F7FFF с независимой моделью; window сохраняет всё окно SFR FD00..FDFF. Counter/history проверяют весь собственный flag word и соседний history byte-guard. Startup DPP0..3=2E/2F/3C/3 исполняется в каждом fresh emulator и проверяется; callback читает SFR DPP при адресации, EXTP expiry отслеживается по инструкциям. Source program в конце каждой группы неизменен. Calibrations/recipes накладываются исключительно на память EmulatorHelper, КС там не пересчитывается. CALLS/RETS явные bridges; аппаратный return stack не моделируется.

## Разобранное первоначальное расхождение extended probe

`B122HR91_failure.json` сохранён как отрицательное свидетельство prototype harness. В нём неправильный invocation thermal address=F4020, хотя own218 CFG читаетF402B. Причина — единственное слово thermal извлекалось по offsets198-byte reference и принимало AND immediate0x20 за адрес. Callback правильно читал0 изF402B, куда prototype не записал255; это далоactive1 при hostfalse.

Исправление использует собственный218 CFG для thermal operand и проверяет совпадение opcode при каждом извлечении. Host predicate не менялся. Исправленные три extended representatives прошли1020 cases каждый; затем выполнен полный текущий прогон всех17. Отрицательный файл помечен `prototype_harness_operand_extraction_bug`; он не является hardware anomaly или доказательством иной firmware арифметики.

## Reference integrity, ограничения и повторение

Все восемь canonical factory checksum mismatches сохранены с точными status/differences; семь имеют исследуемый DK2-рецепт, восьмой B126ES01 — recipe absent. Никакие stock bytes/таблицы КС на диске не исправлялись. Совпадение сырых consumer функций не повышает целостность reference и не доказывает аппаратную пригодность образа.

На B120EQ16 и B122HR91 [отдельный cache/hold/report proof](../797_dk2_cache/REPORT.ru.md)
проверяет 17376 сценариев, включая source-selector=1. Class0 не очищает
старые RAM records; их дальнейший отбор и сериализация зависят от cached
class/status. Этот двухобразный контракт не перенесён на остальные 38 рецептов.

Отсутствуют hardware/стенд, весь enclosing caller/controller, scheduler/interrupts, диагностика/cache/transport целиком, upstream physical inputs и downstream аппаратные эффекты. Заданы синтетические состояния и startup DPP, но реальный runtime-DPP caller не установлен. Класс0/широкое окно/ранний counter flag не объявляются физическим DK2-off или ошибочным рецептом: конечная роль остаётся unknown.

```sh
uv run python tools/verify_797_dk2_groups.py --native
```

Без `--native` повторяется42 source-byte/operand inventory и сборка manifest при наличии matching native files всех17 групп. Нужны ignored factory BIN и существующая локальная исправленная C166 Ghidra; её установка не меняется. Источники/URL/EEPROM/VIN в артефакты не добавлялись.
