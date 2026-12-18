# 797: собственные scalar consumers 42 canonical word-профилей

[English](REPORT.md) · Русский

## Результат и рекомендации для UI

Для всех42 canonical D0000 word-профилей собственные markup slots сопоставлены с собственными полными исследуемыми consumer slices. Тринадцать групп прошли native emulation: **6268 случаев**. Перенос ограничен сырыми функциями кода; физические RPM/температура, назначение вентилятора и физический эффект отсечки не установлены. После native review интегрированы только tools/build_db.py, две generated DB копии и профильные регрессии. Source DB/core/params/maps/shared docs и образы этой веткой не менялись.

Рекомендации применимы только к конкретным per-profile адресам и code guards из `scalar_manifest.json`; не выбирать их по общему ярлыку797 или совпадению короткого prefix. `checked` не повышать.

- `Ind_FuelOff`: два u16 LE raw-слота, подписи «режим0» и «режим1». Не вводить отношения `slot1 < slot0`: в коде это выбор альтернативных уставок, не доказанная пара включения/возврата. Технический диапазон0..65535, физическая шкала неизвестна.
- `Ind_Vent`: четыре u8 raw-слота **в собственном исходном порядке**: снятие флага1, установка флага1, снятие флага2, установка флага2. Для обычного редактора пары `[[0,1],[2,3]]` с `OFF<=ON`; равенство допускается. Технический диапазон0..255; minus40, °C и название конкретного физического исполнительного устройства не подтверждены.
- В текущем snapshot42/42 stock удовлетворяют `OFF1<=ON1` и `OFF2<=ON2`. Это измерение штатных байтов, не доказанный физический safe range.
- Первая исходная пара байтов `Ind_FuelOff` во всех42 составляет LE mode0, вторая — LE mode1; адреса и исходный byte order записаны явно. Для `Ind_Vent` порядок не сортируется: каждый исходный индекс сопоставлен собственным ON/OFF-read, а не унаследован с EQ16.

Формат `raw_u16le`/`raw_u8` в рекомендациях — описание контракта, не новое имя формулы production API. Нельзя просто поставить старую u16-формулу raw на четыре u8 адреса. Сохранять атомарное применение, expected-byte checks и обязательный пересчёт КС существующего движка.

## Что измерено

Источник slot inventory — текущий `markup.get(sw)["params"]`, без изменения source DB. Для каждого образа подтверждены canonical factory sourceSHA из `guardmanifest_all.json`, собственные markup адреса, значения и точная привязка к typed чтениям кода. Никакие неизвестные адреса не выводятся по разнице баз двух образов.

По полным EQ16 slices найдены собственные участки, с проверкой всех неизменяемых opcode/branch bytes и декодированием всех изменяемых адресов/битов:

| Участок EQ16 | Размер | CFG инструкции | Доказанная сырая функция |
|---|---:|---:|---|
| 3C884..3C8B2 |46|13|u8 hysteresis, флаг канала1, bit7|
| 3C9D0..3C9FC |44|13|u8 hysteresis, флаг канала2, bit0|
| 9D282..9D2B2 |48|15|mode1 threshold, counter и flags.bit2|
| 9D2F2..9D32C, внешний выход9D464 |58|18|mode selection, saturating sum, request bits|
| helper20FDC..20FEA |14|6, два RETS|насыщаемое unsigned u16 сложение|

End addresses exclusive. Полный helper CFG и полные ограниченные slice CFG измерены в каждом из13 представителей; все байты покрыты достигнутыми инструкциями и сверены с собственным BIN. Всего **845 byte-checked инструкций** (65×13). Все прямые branch exits slices проверяются на точное совпадение с объявленными; indirect flow запрещён. У enclosing functions полный CFG не заявляется.

Каждая из42 строк manifest содержит собственные entry/end/SHA каждого slice, все decoded operands, SHA полного14-byte helper и полный conservative ROM guard `[0,B0000)`. Внутри группы все четыре полные consumer slice byte sequences и invocation operands побайтно/численно равны своему native-представителю. Различия штатных значений калибровок сохраняются отдельно, а не маскируются нормализацией образа.

## Функции и ограничения контекста

Оба u8 гистерезиса исполняют `input>ON => set; else input<OFF => clear; else preserve`. Источник у двух каналов одного профиля совпадает, выходы — разные собственные logical bytes. Явный EXTP2C привязывает threshold reads к своим B1xxx-адресам независимо от DPP0. Контекст входа/выхода зависит от DPP2; в тестах3C/3D дают разные реальные RAM aliases. Инверсия OFF>ON не является обычным упорядоченным гистерезисом: первая ветка установки имеет приоритет; обычный UI должен её отклонять.

Два u16 выбираются bit0 собственного mode RAM word; mode0/1 записывается в собственный selected RAM word. Полный helper насыщает сумму выбранной уставки и собственной дополнительной калибровки. Если собственный IRAM input строго больше суммы, выставляются два собственных SFR bits и сбрасывается собственное RAM word; иначе request bit снимается. Равенство не считается превышением.

Отдельный counter slice использует **mode1** threshold. При input>threshold counter увеличивается пока ниже собственного limit, затем ставится flags.bit2; во время увеличения прежний bit2 сохраняется. При input<=threshold counter и bit2 сбрасываются. Период вызова и физические единицы счётчика неизвестны.

u16 calibration reads требуют **DPP0=2E**, поскольку адресуются обычными logical offsets, а не явным EXTP. Четыре native alias controls в каждой группе устанавливают DPP0=2C/2F и различимые слова именно по альтернативным физическим адресам: исполняемый код читает их. Нельзя выдавать выбранную физическую BAXXX-калибровку за независимо установленный runtime-DPP caller.

## Реальные группы и различия

| Представитель | Профилей | own u16 source | Request / also-set SFR bits | own hysteresis input |
|---|---:|---|---|---|
|B120EQ16|6|F8A2|FD14.11 / FD14.10|831D|
|B174DT07|4|F810|FD14.11 / FD14.10|831C|
|B174DR03|6|F810|FD14.11 / FD14.10|831C|
|B114ER17|8|F810|FD14.11 / FD14.10|831D|
|B126ES01|1|F80E|FD16.5 / FD16.4|82ED|
|B119DQ01|6|F810|FD14.11 / FD14.10|831D|
|B105DQ09|4|F8A2|FD14.11 / FD14.10|831C|
|B122HR91|1|F810|FD16.5 / FD16.4|8340|
|22YC041S|1|F810|FD16.6 / FD16.5|8343|
|B126ER02|1|F80E|FD16.6 / FD16.5|82F2|
|B103CU03|1|F810|FD14.11 / FD14.10|831D|
|22YB072S|1|F810|FD16.5 / FD16.4|8342|
|B11KSS01|2|F810|FD14.11 / FD14.10|831C|

В частности, B126ES01/B122HR91/22YB072S используют FD16.5 и FD16.4, а 22YC041S/B126ER02 — FD16.6 и FD16.5. Перенос названия EQ16 FD14.11/FD14.10 на эти пять профилей был бы неверен. Общие нейтральные подписи режимов и каналов описывают роль кода, а не идентичность физического устройства или одинаковый выходной бит.

Полный canonical перечень с собственными slots и значениями:

| Профиль | fuel mode0/mode1 LE addr | fuel raw | vent off1/on1/off2/on2 addr | vent raw | native группа |
|---|---|---|---|---|---|
|B120EQ16|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B120EQ16|
|B103ER12|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B120EQ16|
|B103EQ12|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B120EQ16|
|B104DQ17|BAD86/BAD88|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B120EQ16|
|B104DR17|BAD86/BAD88|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B120EQ16|
|B120ER16|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B120EQ16|
|B174DT07|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174DT06|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174DT05|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174CT04|BAD8C/BAD8E|24800/24800|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174DR03|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B173CR03|BAD8C/BAD8E|24800/24800|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DR03|
|B174CR03|BAD8C/BAD8E|24800/24800|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DR03|
|B173DR01|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B105DR10|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B109DR02|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B114ER17|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B119DR02|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B114ER17|
|B120ER19|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B114ER18|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B101CR02|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B114ER17|
|B104CR01|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B114ER17|
|B104CR02|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B114ER17|
|B121ER17|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B126ES01|BAC38/BAC3A|24960/24960|B1878/B1876/B1879/B1877|188/194/224/224|B126ES01|
|B119DQ01|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B119DQ01|
|B122HR01|BAD88/BAD8A|26160/24960|B1D3B/B1D39/B1D3C/B1D3A|195/200/189/195|B119DQ01|
|B102CR06|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B119DQ01|
|B101CR01|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B119DQ01|
|B120ER17|BAD88/BAD8A|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B119DQ01|
|B133ER17|BAD88/BAD8A|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B119DQ01|
|B105DQ09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B105DR09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B108DQ09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B108DR09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B122HR91|BAD82/BAD84|24400/24960|B1DC4/B1DC2/B1DC5/B1DC3|189/195/191/198|B122HR91|
|22YC041S|BACF2/BACF4|24400/24400|B1DC5/B1DC3/B1DC6/B1DC4|189/195/191/198|22YC041S|
|B126ER02|BAC44/BAC46|24960/24960|B1878/B1876/B1879/B1877|188/194/224/224|B126ER02|
|B103CU03|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B103CU03|
|22YB072S|BACC6/BACC8|24400/24400|B1DC4/B1DC2/B1DC5/B1DC3|189/195/191/198|22YB072S|
|B11KSS01|BAD88/BAD8A|25000/24200|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B11KSS01|
|B13KSS02|BAD88/BAD8A|25000/24200|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B11KSS01|

## Native проверки

**4752 hysteresis +624 counter +840 selected-output +52 DPP0 alias =6268**, все прошли. Различия числа случаев групп связаны с различимыми границами собственных stock threshold/addend и устранением дубликатов граничных входов.

- Hysteresis: собственные stock пары и контроль100/90;0/255, соседние и равные значения порогов, оба прежних состояния, DPP0=0/2E/3FF и DPP2=3C/3D.
- Counter: собственные stock threshold/limit и контроль1000/2; threshold−1/threshold/threshold+1, counter limit−1/limit, оба прежних bit2 и DPP2=3C/3D.
- Selected: собственная stock пара, различимая1000/2000 и65500/65535; оба режима, saturating sum с собственным addend, соседние/равные значения суммы, оба прежних request bit и DPP2=3C/3D.
- Alias controls: DPP0=2C/2F, оба режима и различимые значения альтернативных ROM addresses.

В каждой пробе независимая host expected RAM model сравнивается со всеми32KB XRAM F0000..F7FFF; дополнительно сохраняются DPP0..3 и собственное IRAM input word. Selected проверяет весь собственный SFR flag word. Остальные SFR/GPR неизменными не заявляются. Весь исходный Ghidra program в конце группы сравнивается с исходными bytes. Калибровочные контроли записываются только в память EmulatorHelper; BIN/образ на диске не пишется. CALLS/RETS saturating helper соединены явными PC bridges, аппаратный return stack не проверен.

## Повторение и машинный контракт

```sh
uv run python tools/verify_797_scalar_groups.py --native
```

Без `--native` повторяется42 byte/operand inventory и сборка manifest при наличии matching native reports всех13 представителей. Нужны ignored factory BIN и существующая локальная C166 Ghidra. Установка Ghidra не менялась.

`scalar_manifest.json` содержит per-profile sourceSHA, source byte/slot order, slot-index→role, own incoming logical addresses, RAM/SFR outputs, own threshold/limit/addend pointers, native group, complete slice/helper evidence и conservative code guard. После root review builder применяет этот контракт к42 canonical профилям: raw labels, собственные ordered_pairs и experimental trust. Физические единицы и checked/verified не добавляются. Param runtime guard реализован отдельной работой root; builder передаёт ему собственный SHA ROM0..B0000 для каждого measured параметра.

## Чего результат не доказывает

Нет hardware/стендовых запусков, полного enclosing caller, scheduler/interrupt execution, доказанного runtime-DPP каждого caller, источников/масштаба входов до собственных logical IRAM/XRAM reads, физической температуры/частоты/RPM, выводов периферии или влияния на двигатель. Логические входы/выходы установлены, физическая цепочка до них и после них — нет. Следующий шаг для физических labels требует отдельных source-writer и hardware-chain доказательств, а не узнаваемого названия DB поля.

Восемь factory checksum mismatches остаются отдельным исходным reference status. Они не исправлялись и не влияют на structural group transfer; native scalar execution не доказывает их аппаратную пригодность. Нормализованные checksum-образы здесь не используются. Алиасы22XC052S/33XCO305 и другие форматы B1C02Q05/B174DR04 не включены в42 canonical scope.

## Интеграционная проверка

`tools/build_db.py` перед применением подписей проверяет exact42 canonical scope,
sourceSHA и checksum-reference status, уникальное13-group ownership,6268 native
case totals и конкретный RESULT каждой группы, полный14-byte arithmetic helper,
все четыре полных consumer slices, decoded/invocation operands, собственные
slot-index/role/address и исходный byte order. Missing field/proof либо
несовпадение вызывает явный ValueError `797 scalar proof`, не молчаливую
публикацию измеренной подписи. Две generated DB воспроизводятся из неизменной
source DB.

Каждый measured scalar получает code_guards SHA `[0,B0000)`, а калибровочные
слоты проверяются выше этой границы. Runtime Param.read проверяет guard до
выдачи ролей/значений; core.set_param идёт через read и отклоняет stale code до
изменения bytes/log. Это консервативная привязка всего кода, а не частичный prefix.

```sh
uv run pytest tests/test_797_scalar_labels.py tests/test_params.py tests/test_markup_coverage.py -q -rs
```

**291 passed,0 skipped,1.32s**. Проверены42 собственных role/format/context
контракта,42 атомарных отказа OFF>ON с сохранением bytes/log и разрешением
равенства, независимость двух mode значений,126 изменений собственного
hysteresis/counter/helper-tail кода с отказом read и set до mutation, пять разных
SFR output mappings,42 per-profile builder reproduction,11 missing/mixed proof
отказов и clean-build byte equality обеих generated DB. Source bytes остались
исходными. Полный общий suite/build выполняет координатор; этот targeted
результат его не подменяет.
