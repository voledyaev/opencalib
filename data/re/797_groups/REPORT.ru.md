# 797: native-группы и строгий manifest canonical profiles

[English](REPORT.md) · Русский

Четыре недостающие DPP0-группы проверены на собственных representatives:
**B174DT07, B105DQ09, 22YC041S, B122HR91**. Все **400/400 primary cases**
и **64/64 selector cases** прошли. Дополнительно для трёх прежних references
измерены полные CFG-границы и пройдены ещё **48/48 selector cases**.

Итог: **34 canonical checksum profiles**, включая пять исходных и
**29 дополнительных кандидатов**. Они перечислены в `guardmanifest.json`.
Это вход для отдельного production review, а не регистрация в редакторе.
Source, DB, production registry, прежние отчёты и образы не менялись.

## Повторение

```sh
.venv/bin/python tools/verify_797_groups.py
```

Нужны локальные verified BIN из предыдущего coverage и установленный Ghidra.
Runner создаёт отдельные временные read-only проекты и копирует в отдельный
scriptPath только `Probe797Groups.java`, чтобы компиляция чужих рабочих
скриптов не влияла на этот probe. BIN не записываются, сеть не используется.

`--baseline-only` повторяет три прежних reference measurement/selector checks;
это не замена полного прогона четырёх новых representatives.

Артефакты:

- четыре `<SW>.json` — native primary+selector и полный CFG-листинг;
- три `<SW>_reference.json` — прежний reference, полные границы и selector;
- `guardmanifest.json` — 34 защищённых canonical profile и 12 исключений;
- `tools/ghidra/Probe797Groups.java` — нативный probe;
- `tools/verify_797_groups.py` — проверка байтов, equivalence и manifest.

## Что нативно исполнено

Для каждого из четырёх новых representatives исполняются неизменённые
инструкции его helper, с его реальными RAM operands:

| Representative | Helper | Accumulator low | Pointer low | Group count |
|---|---:|---:|---:|---:|
| B174DT07 | 957B0 | 87C6 | 87CC | 87D4 |
| B105DQ09 | 958F0 | 87BA | 87C0 | 87C8 |
| 22YC041S | 957E6 | 87EE | 87F4 | 87FC |
| B122HR91 | 957E6 | 87EA | 87F0 | 87F8 |

100 primary cases на representative:

- 48 stock блоков при исходном DPP0 `0` и `3FF` — 96 cases;
- нулевой счётчик с младшим адресом 0000;
- перенос от аккумулятора `FFFFFFF0` на четырёх байтах;
- последние четыре байта страницы;
- полный 16-КБ блок с переносом.

Четыре дополнительных контроля используют исходные DPP0 `2E/3D/3FF/0`.
DPP1=`2F`, DPP2=`3C`, DPP3=`3`. Guard проверяет все четыре DPP, всю RAM
`F0000..F7FFF`, сумму и возвращаемый указатель, GPR
`r0/r6/r7/r8/r9/r13/r14/r15`, ROM вне CPU/SFR окна `FE00..FFFF`.
Независимая Java-модель суммирует исходные LE16 слова modulo `2^32`.
Все 96 stock результатов у каждого representative совпали и с моделью,
и с сохранёнными checksum fields.

Selector отдельно исполнен на семи references, по 16 cases:
индекс `0/1/2/47` × `FF12.10=0/1` × DPP0 `0/3FF`.
Проверяются собственные входной index и выходные pointer operands,
полная RAM, DPP0..3, сохранность инъецированного FF12 и результат `3800/2D`.
Низкая альтернативная таблица отвергается по фактическим исходным байтам.
У selector **три RETS**: конец не определяется первым линейным return,
а native остановка учитывает фактический выход reject-alternative/default.
RETS не исполняются; аппаратный стек не моделируется.

Суммарно в текущем proof: **400 primary +112 selector executions**.
Основные helper прежних B120EQ16/B120ER19/B126ER02 повторно не исполнялись:
их предыдущие native evidence сохранены и указаны в reference JSON.

## Полные границы, а не helper-only fingerprint

Для caller, helper и selector выполнен CFG-обход от реальной точки входа.
Caller находится по уникальному прологу и условию входа. Прямые ветви и
fallthrough обходятся, тела CALLS не включаются в вызывающую routine,
но их точные адреса записываются; вызовы измеренных helper и selector
из caller проверяются отдельно. Непрямые переходы и выход из ограниченного
диапазона прерывают measurement.

В каждой тройке весь contiguous span покрыт декодированными CFG instructions:

| Routine | Байт | Инструкций | Терминальных RETS |
|---|---:|---:|---:|
| Caller | 2A0 | 218 | 1 |
| Helper | 5A | 31 | 1 |
| Selector | EE | 85 | 3 |

Измерены **21 полная routine на семи файлах**, побайтово сверены
**2338 инструкций**. Полный caller при этом **не исполнялся**: CFG и SHA
не заменяют проверку runtime условий, вызываемых error/OS routines или ECU.

| Reference | Caller [start,end) | Helper [start,end) | Selector [start,end) |
|---|---|---|---|
| 22YC041S | 0x95346..0x955e6 | 0x957e6..0x95840 | 0x95840..0x9592e |
| B105DQ09 | 0x95450..0x956f0 | 0x958f0..0x9594a | 0x9594a..0x95a38 |
| B120EQ16 | 0x95450..0x956f0 | 0x958f0..0x9594a | 0x9594a..0x95a38 |
| B120ER19 | 0x95310..0x955b0 | 0x957b0..0x9580a | 0x9580a..0x958f8 |
| B122HR91 | 0x95346..0x955e6 | 0x957e6..0x95840 | 0x95840..0x9592e |
| B126ER02 | 0x951e4..0x95484 | 0x95684..0x956de | 0x956de..0x957cc |
| B174DT07 | 0x95310..0x955b0 | 0x957b0..0x9580a | 0x9580a..0x958f8 |

## Условия включения в guardmanifest

Для каждого canonical ID проверены размер `D0000`, собственный primary ID
по `B8337`, полное совпадение 48 stored sums, отсутствие missing ranges,
четыре прежних anchors и **полное побайтовое равенство всех трёх измеренных
function spans** одному из native references. Не только helper, но и
selector и весь caller совпадают в пределах каждой принятой группы.

В manifest входят четыре исходных anchors, три full-function SHA anchors,
startup DPP anchor `258..268`, фиксированные 48 BOUNDS и их digest.
Дополнительно требуется ненулевой LE u32 по `1E0`: это исключает выбор
низкой альтернативной таблицы, не исследованной как отдельный формат.
Observed value во всех canonical файлах — `01E000FA`.

Первоначальные stock SHA служат identity исследованных inputs. Для
редактируемого профиля используются перечисленные format/code/bounds guards,
а не требование неизменного SHA всего BIN. Остальная арифметика и strategy
repair общие с ранее проверенным B120: нормализовать все 48 sum/inverse pairs
на копии, вычислить, записать согласованные пары, проверить все записи.
Ни один новый stock-файл этим runner не исправляется.

Это checksum-profile eligibility, а не отметка доверия всем рецептам,
паспорту, картам или физическому ECU. `checked` не меняется, firmware save
не включается. Аппаратный результат, runtime DPP и достижимость всех путей
остаются за пределами proof.

## Точный список canonical profiles

| Native reference | Canonical ID с 48/48 и полным code match |
|---|---|
| B120EQ16 | B120EQ16, B103ER12, B103EQ12, B104DQ17, B104DR17, B120ER16 |
| B174DT07 | B174DT07, B174DT06, B174DT05, B174CT04, B174CR03, B173DR01, B105DR10, B109DR02 |
| B120ER19 | B119DR02, B119DQ01, B120ER19, B122HR01, B114ER18, B102CR06, B101CR01, B101CR02, B104CR01, B104CR02, B11KSS01, B13KSS02 |
| B105DQ09 | B105DQ09, B105DR09, B108DQ09, B108DR09 |
| B122HR91 | B122HR91 |
| 22YC041S | 22YC041S, 22YB072S |
| B126ER02 | B126ER02 |

34 ID включают исходные B120EQ16/B120ER16/B120ER19/B122HR01/B126ER02;
остальные 29 — дополнительные кандидаты для координатора. Даже при
побайтовом совпадении кода чужой ID не разрешается без явной записи профиля.

## Три неустранённых recipe fields

| ID | Function | Адрес | DB stock | В файле |
|---|---|---:|---:|---:|
| B119DR02 | adsorber | B9A31 | 0 | 3 |
| B119DQ01 | adsorber | B9A31 | 0 | 3 |
| B109DR02 | adsorber | B9A31 | 0 | 3 |

Их checksum profiles соответствуют условиям manifest, но это не разрешает
adsorber recipe вопреки mismatch. Поля не исправлялись и не замалчивались;
они сохранены в `unresolved_markup_fields` каждого профиля. Проверка ожидаемых
байтов и атомарный отказ при несовпадении должны оставаться обязательными.

## Исключения и неоднозначности

| ID | Измеренный блокер |
|---|---|
| B174DR04 | Vendor container; decoded payload map и primary-ID slot не установлены |
| B174DR03 | 47/48; stored fields расходятся с расчётом |
| B173CR03 | 44/48; stored fields расходятся с расчётом |
| B114ER17 | 44/48; stored fields расходятся с расчётом |
| B126ES01 | 44/48; stored fields расходятся с расчётом |
| 22XC052S | Тот же BIN, что B122HR01; primary ID B122HR01, не новая canonical version |
| B1C02Q05 | Иной EXTP layout: 28/32 доступных сумм; физические 0..7FFF отсутствуют |
| B103CU03 | 47/48; stored fields расходятся с расчётом |
| B120ER17 | 44/48; stored fields расходятся с расчётом |
| 33XCO305 | Неверифицированный alias B120ER17; declared ID отсутствует; 44/48 |
| B133ER17 | 44/48; stored fields расходятся с расчётом |
| B121ER17 | 44/48; stored fields расходятся с расчётом |

Ни одно расхождение stored checksum не трактуется как доказательство
неисправности железа или обязательного отказа ECU. Условия запуска проверок
могут ограничивать путь. Неизвестный формат не назван неверным образом.

Следующий шаг — отдельный review и интеграция координатором конкретного
manifest. Generic `797+`, alias ID, vendor container и legacy incomplete
layout не включаются автоматически.
