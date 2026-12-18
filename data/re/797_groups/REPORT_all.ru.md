# 797: 42 canonical profiles независимо от factory table consistency

[English](REPORT_all.md) · Русский

`guardmanifest_all.json` содержит **42 canonical primary ID** с измеренной
арифметикой, полным code binding и фиксированными BOUNDS. Из них у 34 файлов
stored table совпадает с расчётом, у восьми — нет. **Несовпадение stored field
само по себе не опровергает алгоритм**, исполненный из собственного кода.
Оно сохраняется отдельным входным статусом, а не подменяется отказом
идентифицировать известную checksum procedure.

Это proof host-математики и основание для отдельного policy review, а не
объявление прошивок повреждёнными, обязательного отказа ECU или аппаратной
корректности repair. Production registry, DB, trust и исходные BIN не менялись.
Прежние `guardmanifest.json` на 34 ID, его reference JSON и `REPORT.md`
побайтово сохранены; их SHA проверены до и после этого шага.

## Повторение

```sh
.venv/bin/python tools/verify_797_groups.py --all-canonical
```

Режим пишет только новые `<SW>_all_reference.json` и `guardmanifest_all.json`.
Нормализация/repair выполняются в Python bytearray и emulator memory, **не
в BIN-файлах**. Ghidra imports read-only, source program bytes дополнительно
сверяются с original после native repair. Новые архивы и внешние данные
не нужны. Default mode прежнего 34-manifest не вызывается этим флагом.

## Новые native cases и полные границы

| Native source | Original helper vs independent model | Original table comparison в 96 stock cases | Selector | Native после RAM repair |
|---|---:|---:|---:|---:|
| B174DR03 | 100/100 | 94 match, 2 mismatch (47/48 ×2 DPP0) | 16/16 | 48/48 |
| B126ES01 | 100/100 | 88 match, 8 mismatch (44/48 ×2 DPP0) | 16/16 | 48/48 |

B174DR03 имеет побайтово тот же полный helper/selector/caller, что прежний
B174DT07, но собственные данные и одно stored mismatch. B126ES01 — отдельная
восьмая DPP0 code group: она также получила полные CFG boundaries, selector
и native repair proof, поэтому в all-manifest нет неизмеренной последней группы.

Для каждого нового source измерены caller `2A0` байт/218 instructions,
helper `5A`/31, selector `EE`/85, всего 334 инструкции. Все bytes этих spans
покрыты CFG и совпали с исходным образом. Selector имеет три terminal RETS,
caller и helper по одному. CALLS из caller на собственные helper/selector
зафиксированы; тела вызываемых routines в caller CFG не включаются.

- B174DR03: caller `95310..955B0`, helper `957B0..9580A`, selector `9580A..958F8`.
- B126ES01: caller `951E4..95484`, helper `95684..956DE`, selector `956DE..957CC`.

Original 100-case matrix и guards сохранены: 48 stock blocks × DPP0 `0/3FF`,
четыре zero/count/carry/page-end controls, DPP1=`2F`, DPP2=`3C`, DPP3=`3`,
полная RAM `F0000..F7FFF`, preserved GPR и ROM вне SFR window `FE00..FFFF`.
Selector проверяется на index `0/1/2/47` × FF12.10 `0/1` × DPP0 `0/3FF`.
После repair все 48 blocks исполняются при DPP0 `3FF`.

Итого текущий шаг: **200 original helper +32 selector +96 repaired-block
native cases**. Итоговые RETS/аппаратный стек и полный caller нативно не
исполняются. Чтение flash и SFR — изолированная модель, не стенд ECU.

## RAM-only normalization и независимая сверка

Для всех 42 исходных файлов независимо выполнена следующая операция
на отдельной копии:

1. Все 48 пар sum/inverse нормализованы к `0/FFFFFFFF`.
2. По фиксированным диапазонам рассчитана u32 сумма LE16 words.
3. Записаны согласованные sum/~sum и повторно проверены все 48 записей.
4. Проверено, что изменились только bytes `+8..+15` checksum descriptors.

Это важно для блока 41, который содержит собственную таблицу: вклад каждой
канонической пары постоянен (`1FFFE` в сумме LE16), а первоначально
повреждённую инверсию нельзя оставлять в вычисляемом input.

Для B174DR03 и B126ES01 **каждая из 48 итоговых сумм** совпала между
независимым Python host calculation, Java host model и исполнением реального
helper на repaired emulator-memory copy. `REPAIR_VALUE` в reference JSON
содержит actual original stored и native/independent repaired value.

У 34 matching files repair RAM copy совпадает с original SHA и не меняет
байты. У восьми mismatching files меняются только записи из явного
`stock_mismatch_indices`. Все original file SHA проверены, BIN output не
создаётся. Repair не называется восстановлением «повреждённой прошивки».

## Guards и статус отделены друг от друга

Каждый из 42 профилей имеет:

- canonical primary ID по `B8337`, размер `D0000`;
- четыре собственных anchors и SHA **полных** caller/helper/selector,
  побайтово равных измеренному reference той же группы;
- startup DPP anchor, nonzero LE u32 guard по `1E0` для исключения иной таблицы;
- таблицу `B7800` с точно теми же 48 BOUNDS;
- `algorithm_native_verified=true` отдельно от `stock_checksum_status`;
- actual stored/calculated values и indices для каждого factory-table mismatch;
- RAM-repair результат и ссылку на native mathematical reference;
- unchanged purpose/DB trust и отсутствие production enablement.

Whole-image source SHA — identity исследованного stock input, не условие
запрета обычных calibration edits в будущем registry. Проверяемые при работе
с отредактированным файлом guards — перечисленные code/ID/format/BOUNDS.

## Восемь factory-table mismatch inputs

| Canonical ID | Stored matches | Exact indices | RAM repair changed records |
|---|---:|---|---|
| B174DR03 | 47/48 | 42 | 42 |
| B173CR03 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B114ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B126ES01 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B103CU03 | 47/48 | 42 | 42 |
| B120ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B133ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B121ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |

Полные actual values, без интерпретации аппаратного состояния. Нативная сверка
каждого repaired field выполнена на двух representatives; остальные строки
проверены независимым host calculation и побайтовой эквивалентностью кода:

| ID | Index | Диапазон | Actual stored | Independent host computed |
|---|---:|---|---:|---:|
| B174DR03 | 42 | 0xb8000..0xbbfff | 0xa163933 | 0xa166a8d |
| B173CR03 | 40 | 0xb0000..0xb3fff | 0x70f5a26 | 0x6f649e8 |
| B173CR03 | 41 | 0xb4000..0xb7f03 | 0x12312566 | 0x12259c60 |
| B173CR03 | 42 | 0xb8000..0xbbfff | 0x9fb2fa1 | 0xa3336dd |
| B173CR03 | 43 | 0xbc000..0xbffff | 0x1b155534 | 0x1b107900 |
| B114ER17 | 40 | 0xb0000..0xb3fff | 0x70f652a | 0x70cb085 |
| B114ER17 | 41 | 0xb4000..0xb7f03 | 0x121bcd74 | 0x121b5841 |
| B114ER17 | 42 | 0xb8000..0xbbfff | 0x9ff37f8 | 0x9ff24cd |
| B114ER17 | 43 | 0xbc000..0xbffff | 0x1b04b131 | 0x1b04ba43 |
| B126ES01 | 40 | 0xb0000..0xb3fff | 0x64bd285 | 0x65692ec |
| B126ES01 | 41 | 0xb4000..0xb7f03 | 0x171f49d6 | 0x1720d315 |
| B126ES01 | 42 | 0xb8000..0xbbfff | 0x9a1bfd2 | 0x9664a17 |
| B126ES01 | 43 | 0xbc000..0xbffff | 0x1c22020d | 0x1c2403ac |
| B103CU03 | 42 | 0xb8000..0xbbfff | 0x9e3108b | 0x9e3279d |
| B120ER17 | 40 | 0xb0000..0xb3fff | 0x75e35f4 | 0x70fc839 |
| B120ER17 | 41 | 0xb4000..0xb7f03 | 0x1228465c | 0x121bcd74 |
| B120ER17 | 42 | 0xb8000..0xbbfff | 0x9d294d4 | 0xa01b8d2 |
| B120ER17 | 43 | 0xbc000..0xbffff | 0x1b06e8d0 | 0x1b068370 |
| B133ER17 | 40 | 0xb0000..0xb3fff | 0x75e35f4 | 0x70fc839 |
| B133ER17 | 41 | 0xb4000..0xb7f03 | 0x1228465c | 0x121bcd74 |
| B133ER17 | 42 | 0xb8000..0xbbfff | 0x9d294d4 | 0xa01a4d5 |
| B133ER17 | 43 | 0xbc000..0xbffff | 0x1b06e8d0 | 0x1b068370 |
| B121ER17 | 40 | 0xb0000..0xb3fff | 0x70f652a | 0x7111cc4 |
| B121ER17 | 41 | 0xb4000..0xb7f03 | 0x121bcd74 | 0x1220f305 |
| B121ER17 | 42 | 0xb8000..0xbbfff | 0x9ff37f8 | 0x9f7e19f |
| B121ER17 | 43 | 0xbc000..0xbffff | 0x1b04b131 | 0x1b04ba43 |

`stock_checksum_status=stored_table_mismatch` — status исходного input.
Он не означает UnknownECU, invalid hardware, гарантированный P0601 или
обязательную проверку этих fields на машине. Нельзя скрывать этот status
при policy, которая разрешит host repair.

## Gate 55 и границы утверждения

В измеренном caller logical byte `0341==55` ведёт к bypass. Если DPP0
на входе равен стартовому `2E`, это читает файл `B8341`; во всех 42 stock
inputs там `55`. Но actual runtime DPP0, входные flags и scheduling caller
не установлены. Поэтому `runtime_context_verified=false` и
`hardware_check_enforcement_verified=false` сохранены в каждом профиле.
Нельзя ни утверждать, что ECU обязательно проверяет четыре различающихся
блока, ни объявлять КС на железе отключённой.

## Полный canonical список по восьми measured code groups

| Native representative | Canonical ID |
|---|---|
| B120EQ16 | B120EQ16, B103ER12, B103EQ12, B104DQ17, B104DR17, B120ER16 |
| B174DR03 | B174DT07, B174DT06, B174DT05, B174DR03, B173CR03, B174CT04, B174CR03, B173DR01, B105DR10, B109DR02 |
| B120ER19 | B114ER17, B119DR02, B119DQ01, B120ER19, B122HR01, B114ER18, B102CR06, B101CR01, B101CR02, B104CR01, B104CR02, B103CU03, B120ER17, B133ER17, B121ER17, B11KSS01, B13KSS02 |
| B126ES01 | B126ES01 |
| B105DQ09 | B105DQ09, B105DR09, B108DQ09, B108DR09 |
| B122HR91 | B122HR91 |
| 22YC041S | 22YC041S, 22YB072S |
| B126ER02 | B126ER02 |

## Что не повышено и что исключено

У B119DR02/B119DQ01/B109DR02 остался отдельный adsorber mismatch
`B9A31`: DB stock 0, input 3. Эти fields не исправлены и находятся в
`unresolved_markup_fields`; checksum mathematics не разрешает применять
recipe вопреки expected bytes. `checked`/purpose trust не повышаются.

Четыре строки DB не становятся самостоятельными canonical DPP0 profiles:

- 22XC052S — duplicate BIN с primary ID B122HR01; secondary token наблюдается,
  но это не новая отдельная версия.
- 33XCO305 — не подтверждённый primary ID, duplicate B120ER17; canonical
  B120ER17 теперь присутствует в all-manifest с честным mismatch status.
- B174DR04 — vendor container, decoded image address map/primary slot не установлены.
- B1C02Q05 — иной external EXTP layout и недостающий physical internal ROM,
  не полный DPP0/48-record формат.

Решение разрешить production host checksum repair с явным предупреждением
о stock table принимает координатор. Этот артефакт поддерживает такое
разделение политики: native-verified arithmetic/guards, input consistency
и аппаратное поведение представлены раздельно. Registry и DB не изменялись.
