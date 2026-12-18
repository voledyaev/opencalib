# I373DB04: continuous scheduler/cache flow

[English](REPORT.md) · Русский

## Измеренный результат

Два прогона в **независимых временных Ghidra projects** дали одинаковую
последовательность исполнения и событий (flow SHA256 в `result.json`).
Получен **continuous ROM CFG with explicit PRIOR/ABI bridges**:
реальный scheduler → штатная init task 3 → producer task 9 → producer task 16.
Обе оси выбранной 2D-таблицы обновились через настоящие вызовы helpers.
Исследовательских PC-gap между producer slices и ручных cache/denominator
seeds в финальном прогоне нет. **Selected 2D lookup и его RAM consumer не
исполнены**: штатный gate холодного состояния закрыл этот путь. Следующая
естественно поставленная задача дошла до конкретного peripheral-ready wait.
A308DA01 в этой партии не исследован; product/catalogue trust не изменён.

Исполнены 11 899 уникальных адресов инструкций. С учётом полных CFG
критических enclosing bodies проверено 25 114 listing rows против заводских
байт. Полные direct CFG 19 roots, CALL edges, computed boundaries и SHA
непрерывных code spans находятся в `result.json`. Транзитивный граф всего
контроллера не объявлен разобранным.

## Собственные caller и расписание

При входе заданы только RAM/ABI baseline и очередь запросов: E002=1040,
E004=8000 (tasks 3, 9, 16). Состояние XRAM EC000..F7FFF и internal RAM
очищено; R0=BEF0, SP=FD80. Реальные инструкции 426A..4288 устанавливают
runtime DPP **3B/1C/3C/3** и CP; реальный initializer 19382 задаёт indexed
base **0005:9038**, relocation byte E67A=0. Это ограниченная подготовка
состояния до entry 595A, не полный cold boot и не аппаратный источник
запросов scheduler. После entry RAM-входы больше не подменяются.

Scheduler 595A читает ready words E002.., выбирает приоритет через PRIOR
596E и читает far pointer из `30800 + 4*task_index`:

| Task | Slot | Wrapper | Реальный следующий путь |
|---|---|---|---|
| 3 | 3080C | 6FC66 | штатные initializers, включая 81B28 и 856F8 |
| 9 | 30824 | 6FCC8 | 2BD46 → 29A8C, producer Y |
| 16 | 30840 | 6FD24 | 24F88, producer X и условный caller карты |
| 19 | 3084C | 6FD62 | 57AC0 → 3FB88 → peripheral routines |

Task 19 не добавлялась host-кодом: она появилась из исполнения программы.
Init task 3 сама формирует необходимые исходные параметры, включая
F0936 через 81CC2 и F0472=2000 hex через 85F7C. Значения делителей в
positive bootstrap flow не задаются вручную.

Enclosing X body 24F88 имеет 6279 decoded instructions, Y body 29A8C —
2903; map caller 20002 — 871. Порядок обновлений в финальном trace:

- task 9: CALLS word-axis helper для index 1A, descriptor 5CC48,
  запись **F0068=0206**, исходный signed input **0831** в соседнее слово;
- task 16: index 19, descriptor 5CBC0,
  запись **F0064=0000**, input **0000**.

Packed результаты независимо сверены с signed16 inline axes
5CC6E/5CBE6 и целочисленной bracket/fraction моделью. Для Y это index 2,
fraction 6; для X — нижнее насыщение. В показанном изолированном исполнении
между этими stores нет host-вмешательств или инъекции прерываний. Реальные
interrupt timing/cache coherence всех остальных режимов остаются неизвестны.

## Почему consumer не исполнен

Физический адрес gate — **F0CF4** (instruction operand 8CF4 при DPP2=3C).
Это не F08CF4. Собственный writer найден на **28806**, reader —
**2880A**, ветвление — **2880E**. Full CFG enclosing 24F88 и отдельный
byte guard 286D0..2885A входят в result.

В исполненном состоянии F0CF8=0, поэтому 28806 обновляет F0CF4 из RL7,
скопированного из F247C. Получено **F247C=0, F0CF4=0**. Native trace
286D0..28720 устанавливает F2478=0: F0CAC=0 и signed сравнение ROM word
**72782** с RAM **F05FC** не допускает активную ветку. Затем 287C8/287CC
читают нулевой F2478, и 287D8/287DA записывают F247C=0. RL6 при gate=1;
ложным остаётся другое условие. Общая локальная логика F247C также зависит
от F2480; дополнительные prerequisites F062A/F0E80 и табличное сравнение
есть в CFG, но в этом short-circuit пути не исполняются.

По 2880E условие NE не выполнено: поток идёт 28810..28842 → 28B1E,
минуя 21442 → 20002 → selected index 641 / descriptor 684F2. Поэтому
арифметический lookup здесь не наблюдался. Его следующий настоящий
consumer в 20022 прибавляет F22CE и сохраняет r4 в **F2312/F0F38**
(20026/2002A); это статически установленные адреса, без native результата
для этого пути. Gate не форсировался.

Нужно установить реальные upstream conditions F0CAC/F05FC и остальные
enable gates для активного состояния, либо воспроизвести сохранённое
валидное состояние машины. Нулевой исход этой одной bootstrap модели
не устанавливает неработоспособность карты или функции.

## Конкретный I/O blocker

После producer task 16 программа естественно поставила task 19. Выполнены
её реальные CALLS и остановка перед self-loop **8D166**:

```
8D15E  bclr FF62.7
8D160  mov FE42,r8
8D164  bset FF42.6
8D166  jnb FF62.7,8D166
```

На границе **FF62=0000, FF42=0040, FE42=0000**. Hardware-ready transition
FF62.7 отсутствует в offline модели. Он не инъецировался; чтение/сравнение
лежит в полном присутствующем ROM. Назначение конкретной периферии здесь
не устанавливалось, missing ROM не заявлен. Для продолжения нужны её
реальный completion input и временная модель либо отдельный явно
ограниченный peripheral bridge. Watchdog/reset и реальные прерывания
могут изменить аппаратную достижимость этой границы.

## CPU и ABI границы

**Установлен backend defect, не дефект ЭБУ.** Infineon C166 Instruction Set
Manual V2.0, printed p110 / PDF p114 описывает snapshot source перед
записью destination у PRIOR; для source=0 результат 0, Z=1; иначе count
leading zeros, Z=0; E/V/C/N очищены, остальные PSW bits сохранены.
[Первичный manual Infineon, Keil-hosted](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf).

`PRIOR_backend_control.txt` сохраняет все 16 single bits + 0/FFFF,
alias/nonalias, flags и guards: **18 distinct native cases прошли;
17 из 18 alias native cases не совпали с manual**. Для 8000/FFFF результат
может случайно совпасть, но Z всё равно неверен. В установленной SLEIGH
запись destination предшествует чтению aliased source. Установленная
Ghidra не менялась.

36 manual-bridge comparisons и RAM/register guards прошли. Bridge применяется
**только 596E / opcode 2B22**, с SHA полного stock body 595A..5A3A. Другие
nonalias PRIOR исполняются backend; незнакомый alias останавливает probe.
Отдельные 42 move/PSW controls прошли. Это не верификация всей C166 ISA.

CALLS/CALLA/RET/RETS и единственный scheduler RETI 59F8 соединяются через
явно моделируемый physical-SP ABI stack. CALLI разрешены только для
собственных ROM table operands: 30894 (7 near targets, проверяемый setup)
и 307F0 (44EA, phase index ограничен 0..7). Это разрешение реальных
indirect calls, без прыжков между несвязанными producer slices.
Same-register MOV использует адресный callback и NZE/CV модель; EXTS/EXTP
и actual DPP SFR учитываются явно. ATOMIC имеет effect-free callback
только для пяти известных opcode/PC в модели без injected interrupts.

SRVWDT **3FB8C / A7 58 A7 A7** имеет отдельный **watchdog-unmodelled bridge**:
PSW не меняется, но reload таймера и невозможность subsequent disable не
эмулируются. Manual p124 / PDF p128 описывает эти реальные эффекты.
Это clockless/no-reset assumption, не полная эквивалентная семантика.
Отсутствие влияния реального watchdog/timer/interrupt timing на достижимость
I/O wait не доказано. Timer/MMIO-зависимости за границей не исследуются.

## Воспроизведение и итоговый scope

`uv run python tools/verify_m73_bosch_map_flow.py` выполняет controls и
flow в двух свежих read-only projects; traces/events должны совпасть.
`--reuse` проверяет artifact SHA, заводские bytes, controls, порядок задач,
оба cache results, selected gate, CFG guards и точный peripheral stop.
Заводской BIN SHA: be44fee171178b685f8ea9f9d909875f52f68ac73ae74cd0d97136aa7a1cd246.
ROM вне 8000..17FFF сохранён в shadow memory; исходный BIN не изменяется.

Доказаны условная bootstrap scheduling/coherence двух осей и штатный skip
выбранного consumer. Полный scheduler→обе оси→2D consumer/store остаётся
**не установлен**. Следующий узкий шаг: активные gate conditions вместе с
completion FF62.7, с сохранением всех перечисленных CPU/time assumptions.
A308, hardware effects и edit/save этим результатом не разрешаются.
