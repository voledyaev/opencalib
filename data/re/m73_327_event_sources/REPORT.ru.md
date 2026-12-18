# I327RC07 / I327RA01: upstream writers → event → diagnostic

[English](REPORT.md) · Русский

На двух собственных профилях исполнена полная source function50000,
вычисляющая **F4450 и F4446**, затем по настоящим соседним CALLS — полная
event function и её diagnostic callees до реальных returns. F4593 вычисляется
собственным phase-writer block из F4131. Между source и event исследователь
не меняет F4450/F4446/F4593; после event tail их сохранность проверяется.

На каждом прошли **62 полные source-event пары,6 отдельных mode-block
controls,1 ожидаемый zero-divisor negative control и42 CPU controls**.
Это69 native cases/циклов +42 CPU на образ, всего222. Zero-divisor control
не является успешным source return и не выдаёт искусственного результата.

**ROM остаётся factory во всех этих опытах.** Положительные code-events
получены на синтетической entry RAM, не на внешних аппаратных сигналах.
Достижимость такого состояния в реальном ECU не установлена. Recipe, trust,
source/DB/product/shared code/docs не менялись, BIN не создаются.

## Собственные границы и реальные CALLS

| Поле | I327RC07 | I327RA01 |
| --- | --- | --- |
| Source entry..конец, исключён | 50000..51826 | 50000..51754 |
| Source bytes /instructions /RETS | 6182 /2096 /1 | 5972 /2027 /1 |
| Настоящий source CALLS | 1CC78→50000 | 1C9AA→50000 |
| Следующий настоящий event CALLS | 1CC7C→51FFA | 1C9AE→51CAE |
| Event entry..конец, исключён | 51FFA..52866 | 51CAE..526F2 |
| Event bytes /instructions /RETS | 2156 /653 /1 | 2628 /787 /1 |
| Phase-writer block | 1A732..1A786 | 1A5E8..1A63C |
| Full direct-call closure | 11 функций /36 CALLS sites | 10 функций /34 CALLS sites |

Адреса hex. Source и event prologue/stack locals/tails/epilogues исполнены,
после каждой пары r0=A000. Между двумя соседними CALLS нет synthetic PC jump:
выполняются реальные8 байт caller code. CALLS/RETS моделируются проверенными
PC bridges со стеком возвратов в probe; аппаратный call stack не заявлен.

Полная closure включает собственные source2D helper30ED8..31048 (368B),
math helpers RC07 57794/577AC/577D6 (24/42/130B), RA01 56294/562AC/562D6
(те же размеры), а также все ранее исследованные event/diagnostic helpers.
Для каждой функции декодированы все прямые branches и все RETS, а не только
первый возврат; computed flow/неожиданные calls отклоняются. Не каждый
статический путь покрыт конкретными fixtures.

`native_layouts.json` закрепляет SHA полных собственных bodies, CALLS map,
phase block, descriptors/axes/data и существенных calibrations. Java до
native cases сверяет обнаруженный граф calls с frozen map. Весь factory
SHA связывает остальные ROM bytes. Все listing bytes сверяются с образом.
Ни короткий prefix, ни перенос RC07 offsets на RA01 не используются как trust.

| ПО | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

## F4593: собственный RAM writer, ограниченная граница handler

26-instruction/84-byte block читает byte F4131 и пишет F4593:

| F4131 | F4593 после block |
| --- | --- |
| 0 | 1 |
| 1 | 2 |
| 2 | 3 |
| 3 | 0 |
| 4 /255 | прежнее значение сохраняется |

Для шести controls прежнее значение задавалось7 до block, что отделяет
отсутствие assignment от выдуманного default. В полной цепочке phase input
F4131=3, поэтому mode0 получается native writer, а не прямой инъекцией F4593.

**Это block внутри более раннего handler, не весь enclosing handler.**
Он не имеет собственного RETS: все пути сходятся на указанном stop.
После block исследователь переводит PC на настоящий соседний CALLS pair.
Обрамляющие IRQ/scheduler/caller до и после этих scopes не исполнены,
их порядок/периодичность не доказаны. F4131 — синтетический RAM input;
его upstream writer и физическое происхождение неизвестны. Внутри этих84B
нет подмены периферийного read искусственным ответом.

## Реальные writers F4450 и F4446

Все setters/clearers ниже принадлежат полной source function50000.
Сводка прямых lower-four-bit writers (OR path /clear path):

| Поле | RC07 | RA01 |
| --- | --- | --- |
| F4450 | 511AE/511C4,511E4/511FA,5121A/51230,51250/51266 | 510E4/510FC,5111C/51134,51154/5116C,5118C/511A4 |
| F4446 | 51754/5176C,516FA/51712,516A0/516B8,5164A/51662 | 5167C/51694,51622/5163A,515C8/515E0,51572/5158A |

Старшие summary/control bits этих bytes тоже вычисляются source; они не
отброшены в fixtures. Event code реально применяет свой ROM603F2=FF и mode
к OR этих bytes. Назначение входных numeric signals как RPM/combustion не
установлено, вычисленные bits не называются физическими пропусками.

### RAM threshold inputs

F4450 зависит от native signed16 metric r2 и RAM word **F4444**, а также
inhibit FD1C.12 и текущего mode. Source выполняет арифметику до сравнения,
а не получает исследовательский готовый predicate. В выбранной synthetic
fixture metric достигает clamp32767 — это **не** репрезентативное аппаратное
измерение. Четыре пары измерили metric, затем проверили threshold32766/32767/32768:

| Metric | F4444 | F4450 | Snapshot0 после полной event |
| --- | --- | --- | --- |
| 32767 | 32766 | 17 | 1 |
| 32767 | 32767 | 17 | 1 |
| 32767 | 32768 | 0 | 0 |

Значения bytes17 в таблицах decimal (0x11). B-path подавлен отдельным RAM
input F4234=FFFF; это не ROM patch. Проверено включающее равенство native
compare при этих inputs, не все возможные metric states.

F4234 участвует в native арифметике/сравнениях, формирующих F4446. Общая
упрощённая формула B-path для всех состояний здесь не выводилась.
12 factory-ROM controls пересекают F4444=0/FFFF,F4234=0/1/FFFF и inhibit0/1.
На одинаковой entry RAM при inhibit0 и обоих thresholdsFFFF получается
**A=0,B=0,raw0=0,snapshot0=0**. При inhibit1,F4234=0 source сам создаёт
**A=0,B=31**, а при F4234=1 —A=0,B=0. Положительные и отрицательные пути
сохранены в JSON; поля A/B не устанавливаются вручную между routines.

### Ненулевой divisor — обязательное условие fixture

Source читает RAM word **F44AE** как divisor при вычислении, передаваемом
32-bit division helper. Для обычных controls задан1000; boundary cases1 и
FFFF также прошли полную пару. Вход0 доходит до own DIVU:
RC07 **577E0**, RA01 **562E0**, где Ghidra сообщает `Remainder by 0`.

Этот отрицательный control принимается только при точном PC/message и
явном marker; остальные emulation errors приводят к отказу. Никакого
числового результата для0 не синтезируется. Это ограничение input/model,
не доказательство hardware trap или ошибки заводского кода: caller может
обеспечивать ненулевой divisor. Writer/реальное происхождение F44AE не
исследованы, единицы не установлены.

FE0C/FE0E в арифметических helpers — CPU math registers MDH/MDL активного
C166 SLEIGH (MUL/DIV), не искусственные ответы ADC/timer. Их значения
вычисляет native instruction model. Аппаратная корректность всей модели
этим не доказана.

## Factory ROM inputs и структуры

Ни один ROM byte в новом proof не меняется. Отдельные ROM controls из старого
prefix-аудита не являются основанием для положительных результатов здесь.

У обоих source реально проверяет **ROM60658=3500** и **601E6=5500** по
RAM F4062. Четыре полные пары подтвердили gate0/1/1/0 при inputs
3500/3501/5499/5500. Внутренний flag записывается в r8.14 у RC07 и r8.13
у RA01; он наблюдается до первого source lookup, а не подставляется.

Source2D lookup вызывает один и тот же полностью связанный helper30ED8,
но собственные descriptors различны:

| Поле | RC07 | RA01 |
| --- | --- | --- |
| Descriptor | 3FE4C | 4F518 |
| Shape | 16×16 | 16×16 |
| X axis | 64752,16 u16 | 64752,16 u16 |
| Y axis | 64730,16 u16 | 64730,16 u16 |
| Byte data | 67446,256 bytes | 67446,256 bytes |
| Inputs/output | F4068/F4062 →F4830 | F4068/F4062 →F4830 |

Назначение/физические единицы карты неизвестны. Полные code/descriptor/data
ranges защищены SHA, но это не новый product catalog или перенос trust.
Другие source bytes ROM603DA/DB/DC/DE и60655 присутствуют в native listing;
их smoothing/control роли не превращены в физические подписи.

При ROM-window controls активируется interpolation в event u16 helper,
поэтому callback `c166_switch_load` допускает **только собственные exact
value ranges двух связанных event curves**, а не произвольно расширенную
ROM область. PC/opcode/следующий8-byte sequence тоже проверяются.
Ghidra installation не меняется.

## Factory source → event → diagnostic history

40 полных пар на образ: перед каждой вызывается собственный mode block с
F4131=3, затем реальные соседние CALLS. Весь source и event tail исполняются.
Все данные targets A/B/mode между этими scopes неизменны исследователем.
Исходные raw counters/snapshots/monitor words0, primary window999,
fault-visit byte F4591=5,FD04.3=1, divisorF44AE1000.

1. 39 пар при inhibit1,F4234=0,F4444=0: source каждый раз вычисляет
   A=0,B=31,mode0. Event native увеличивает raw0 от0 до39; snapshot остаётся0.
2. Меняются **только inputs** F4444/F4234 наFFFF и inhibit на0.
   Source сам вычисляет A=0,B=0,mode0. Event не добавляет нового события,
   захватывает raw39 и после полной функции выдаёт:

```
raw0=0, snapshot0=39, state35=0203, state36=0203
```

0200 связан с own monitor35=P0300/P0363 и36=P0301/P1301; tail bookkeeping
добавляет0003. Это реальные state writes, не проверенные persistent DTC/MIL.
Условные200-window clears и прочие ограничения полной event function
описаны в `../m73_327_events/REPORT.md` и здесь не отменяются.

Положительные события в этой history — результат **synthetic numeric entry
state**, включая0 comparison и clamp, а не зарегистрированные физические
сигналы. Доказана вычислительная цепочка при inputs; её аппаратная
достижимость не установлена. В режиме0 проверена одна полная history;
остальные mode controls не выдаются за полные histories цилиндров.

## Воспроизведение и остаток

```sh
uv run python tools/verify_m73_327_event_sources.py
```

Own JSON содержат full listings, metrics, сохранность targets, отрицательный
zero-divisor marker и history.
Каждый запуск компилирует отдельные temporary copies только трёх scripts:
`ProbeM73327EventSources.java`, `VerifyImage.java`, `ProbeMoveFlags.java`.
Общий tools/ghidra не используется как scriptPath. SHA исполненных copies
записываются в own JSON и сверяются с текущими исходниками после run.
Финальный изолированный прогон222 проверок закреплён в
`execution_manifest.json` с SHA runner, scripts и evidence. `native_layouts.json` содержит собственные
byte guards двух профилей. Breakdown на образ:62 successful full pairs,
6 phase-block controls,1 expected arithmetic rejection,42 CPU controls.
`--inspect` пишет отдельный файл и не перезаписывает native evidence.

High RAM F0000..F7FFF и flags перед fixture зануляются; входные registers
r0=A000,r6=1234,r7=5678,r8=A55A,r9=4321,r14=0,r15=FFFF. Кроме перечисленных
RAM inputs, остальные RAM inputs остаются одинаковыми в соответствующих
contrasts. Никакой emulator RAM не объявлена аппаратным измерением.

Конкретный остаток — writers F4131/F44AE/F4444/F4234 и других числовых
inputs, полный enclosing phase handler и IRQ/scheduler/caller conditions.
Реальный порядок **двух source/event CALLS** установлен и исполнен;
порядок phase handler относительно этой пары не установлен. До его
доказательства остаётся явный PC-gap между mode block и caller pair.
Off recipe, hardware effect и новая product trust из этого proof не следуют.
