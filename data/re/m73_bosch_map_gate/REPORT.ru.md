# I373DB04: источники active gate и граница positive path

[English](REPORT.md) · Русский

## Итог

Установлены собственные producer цепочки F2478/F247C/F0CF8 и локальные
условия пути к selected 2D descriptor 684F2. Часть предикатов проверена
исполнением stock-инструкций без host-записи в gate, cache, счётчики или
делители. **Полный positive scheduler→обе оси→selected 2D consumer/store
не установлен.** Числовое продолжение DIVLU с нулевым divisor и hardware
completion FF62.7 не подменялись. A308 не переносился; product/source/
каталоги/образы/Ghidra не изменены.

Два свежих read-only Ghidra projects дали одинаковые записи controls и
исполнения. Проверено **45 176 listing/trace rows** против заводского BIN.
`result.json` содержит 13 новых full CFG roots и пять побайтово проверенных
full CFG из предыдущего flow-аудита. Это критические bodies, не весь
транзитивный граф ЭБУ.

## Точное значение gate в нужной точке

Адреса ниже физические; для operands 8000..BFFF actual DPP2=3C.
Обозначение `s16` — signed raw word, не физическая единица.

В точке **28720** F2478 получает предикат:

```
P = (F0CAC != 0 OR s16(F05FC) > 1000)
    AND F062A != 0
    AND F0E80 != 0
    AND s16(F0268) > s16(ROM[72870 + 2*F0F18])
```

F0F18 производится как boolean на 26C4A; его штатные значения 0/1 выбирают
raw thresholds **2560/3584**. Последнее сравнение строгое. Происхождение
F0268: producer 40030, writer 4425E; init writer 859A6.

В **287DA** F247C получает `R AND P AND NOT S`, где:

- R — результат собственного блока 2864A..286A8: семь boolean prerequisites
  F246E/F246D/F2468/F2466/F2465/F24D8/F24D9 ненулевые,
  bit2 F08820 очищен и F08EA2=0;
- S — inhibitor 28758..28786:
  `F08FA4 != 0 AND byte(F082A2) < 3 AND F08A76 == 0`.

В **28800/28806** действует history selector:

```
если F0CF8 != 0: F0CF6 = F247C; F0CF4 сохраняется
иначе:          F0CF4 = F247C
```

Reader **2880A**, branch **2880E** проверяют F0CF4. Это именно F0CF4,
не F08CF4. При нуле поток 28810..28842 → 28B1E пропускает selected caller.

**F2478 и F247C — переиспользуемые working cells.** Позже та же функция
записывает в F2478 другое условие на 28BDA, в F247C — другое на 28C18.
Их RAM-значение в конце task нельзя читать как постоянный active flag.

Для исследованного enclosing path вызов 21442 → 20002 → index 641 также
требует F0D08=2, F0D04∈{0,1}, F0AE2=0. В 21442 first/second loop counts
F2489/F2438 взаимно выбираются по изменению F0AE2 относительно F0624;
при F0AE2=0 ровно один из этих двух counts ненулевой. Ветви 21524/2153A
тогда вызывают 20002. Следующий consumer r4 в 20022 добавляет F22CE,
20026/2002A сохраняют F2312/F0F38. Эти локальные условия выведены из
собственных CFG; достижение такого активного состояния на аппаратуре
этим не доказано. F0D08=2 производится штатным transition на 2894C,
а не предоставляется как свободный внешний input.

## Откуда приходят множители P

### F0CAC: filtered-state predicate

Собственный caller **1D40A**, writer **1DA46**:
`s16(F0C36) <= signed ROM7298C (150)`.
Init 82686/8268A читает ROM7298E и задаёт **F0C36=3750**.
1D7A0..1D7BC фильтрует F0C36 к target F0C30 с coefficient ROM728CC,
fixed-width multiply/divide и scale 8192. Producer target F0C30/F0C32
находится в той же функции. Физический источник этого filtered state
не установлен; это штатный RAM-результат, не допустимый arbitrary seed.

На реальном init snapshot исполнен native leaf **1DA36..1DA4A**:
3750 против 150 даёт F0CAC=0. Сравнение inclusive `<=` подтверждается
собственными CMP/branch bytes; положительное аппаратное состояние не
заявлено.

### F05FC: hysteresis/counter

Producer **28408..28478** использует F04E2 и persistent byte F0486.
При `s16(F04E2)<=41` или `>=123` устанавливает F0486=1;
внутри открытого интервала (41,123) сохраняет prior F0486.
При F0486=0 counter очищается, иначе прибавляется E0EA с clamp 10000.
First factor использует **строго F05FC>1000**.

Actual init **82592/82596** задаёт F04E2=93; prior F0486=0. Реальный
initializer **8D20C** задаёт E0EA=2. Три bounded native producer executions
после настоящей init task 3 дают F05FC=0 и first factor=0. Counter или
signal не поднимались host-кодом для удобного positive результата.

F04E2 имеет реальные writers 4DD92/4E298 в 4C854 (task 15): native signal
F04E8 и IIR state F141E, последующая division-by-4. Доступ к этим RAM
результатам не объявлен внешним hardware input. Кроме того, enclosing X
сбрасывает F05FC на **262AA**, init — на 825EE. Локальный counter producer
не доказывает монотонного накопления по полным циклам caller.

### F062A: sticky enable

Writer **28590** устанавливает F062A=1, если
`s16(F0404) <= ROM726BE (4800)`; при другом результате prior byte
сохраняется. F0404 производится **40030 → 422EA**, init writer 86016.
Это raw code values; ни обороты, ни температура не выводятся из названий.
Числовой upstream результат для исследованного scheduler state остаётся
не установлен из-за DIVLU boundary ниже.

### F0E80: invocation counter prefix

Producer **22FAE** начинается с native increment F053C, saturating result
в F2374 (0..32750), сохранения updated persistent counter на 23014.
В **2302A..2303E** stock lookup index **675** сравнивается с F2374.
Own slot 5AA0C → descriptor 68944; восемь raw16 values 7BC02 равны
**150**. При штатном valid cached index интерполятор возвращает 150,
и producer ставит F0E80 при **F2374>=150**.

После настоящей init task 3 выполнены **150 native prefix invocations**
22FB4..23042 с реальными вложенными lookup/axis helpers. Persistent
counter и enable flag не задавались host-кодом:

| Prefix invocation | F2374 | F0E80 |
|---:|---:|---:|
| 1 | 1 | 0 |
| 149 | 149 | 0 |
| 150 | 150 | 1 |

SP/ABI guards прошли; F2478/F247C/F0CF8/F0CF4 не изменились от этих units.
**Это не 150 полных controller cycles.** Полный 22FAE содержит 2591
инструкцию и 79 CALLS, из них 77 после unit end 23042. Его tail
23860/23870/2387A переиспользует F2374 для других расчётов. Persistent
F053C сбрасывается на **27110** в enclosing X до вызовов 22FAE, а также
на 81CD8 в init. Нет доказательства, что 150 реальных cycles подряд
минуют reset и сохраняют нужные остальные условия. Tail не исполнялся
150 раз, no-reset physical/cyclic conclusion не делается.

## F0CF8 и периодический producer

Для F0CF8 найден только direct reader 287FA и direct clear **29A34**
в reset body 29A2A, исполняемый при low byte r8!=0. Direct nonzero writer
не установлен. Полный reset CFG охраняется. Поиск literal references не
исключает computed pointers/copy aliases или interrupt writes, поэтому
F0CF8 не объявлен глобально постоянным нулём и не используется как
разрешённый input control.

Real periodic producer **8D274** вызывает request helper 58D8;
реальная init 8D20C задаёт default periods. Native unit из 100 вызовов
8D274 сформировал requests: task 15 каждый вызов, task 16 каждые 2,
task 17 каждые 10, task 20 каждые 100. На вызове 100 pending words
E002=0001, E004=C800. Это проверенные **handler invocation counts**, не
миллисекунды и не 100 выполненных scheduler cycles. E0EA может отдельно
обновляться 4E2B4 из selector 418; default 2 не объявлен универсальным.
Аппаратный timer/IRQ contract этих invocations не установлен.

## Реальный upstream и первый numeric unknown

С реальной инициализацией и собственной очередью исполнен scheduler path
**3 → 9 → 15 → 16 → 17**. Ни gate, ни denominator не подменялись.
Путь прошёл прежний DIVLU 41426, но до writer F0404 встретил:

```
414EC  mov r4,F04FE
414F8  DIVLU r4                ; native divisor = 0
414FA  mov F061E,MDL           ; немедленное чтение invalid quotient
```

Между DIVLU и чтением **нет V/overflow branch и нет MDL overwrite**.
Позднейшие math instructions не отменяют уже сохранённый unknown F061E.
F04FE имеет штатный clear на 27480 под factory feature byte ROM728E8=0.
Значение 0 не заменялось на ненулевое, arbitrary quotient не выбирался.

[Infineon C166 manual](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf),
printed p74 / PDF p78, и
[ST10 programming manual](https://www.keil.com/dd/docs/datashts/st/st10_pm.pdf),
p72, задают V для нулевого divisor; numeric MDH/MDL не valid.
Поэтому **numeric F0404 после этого пути unknown**. Это граница
числового доказательства, не утверждение дефекта прошивки или аппаратной
невозможности продолжения. Native artifact останавливается **до** этого
DIVLU и не продолжает исполнение с выдуманными числами.

Отдельный исходный scheduler baseline (3 → 9 → 16 → естественно queued 19)
сохранил selected gate=0 и тот же конкретный I/O stop **8D166**:
FF62.7=0 после BCLR FF62.7, write FE42 и BSET FF42.6. Completion не
инъецировался. Task 19 enqueue происходит в **init task 3** через 8DD46;
его исполнение следует за 9/16 по приоритету, это не доказательство,
что именно task 16 создал запрос. Interrupt preemption этого wait и
дальнейшие аппаратные события не моделировались.

## Controls, guards и границы

На каждый свежий project: 42 MOV/PSW controls; PRIOR 18 distinct native
cases проходят, 17 из 18 alias native cases расходятся с manual;
36 manual-bridge checks и register/RAM guards проходят. Negative control
сохранён отдельно. Exact PRIOR bridge только **596E / 2B22** с SHA
stock scheduler body; installed Ghidra не менялась.

Сохранены physical-SP ABI bridges и bounded собственные CALLI tables.
ATOMIC в модели без injected interrupts имеет exact PC/opcode guard,
включая request-helper 58FE. SRVWDT 3FB8C имеет явный
watchdog-unmodelled bridge: flags preserved, reload/time/reset effects
не моделируются. Отсутствие timer/watchdog/MMIO влияния на аппаратную
достижимость не утверждается.

Контроли: RAM baseline, R0/SP, первоначальная request queue,
entry/invocation count ограниченных units. Штатные RAM результаты:
сами счётчики, flags, enables, indexed outputs и gates. **Квалифицированных
external sensor input controls в этой партии не установлено.** Не
используются arbitrary writes в F0CF4/F247C/F2478/F0CF8, counters или
divisors. Unit PC windows явно отделены от continuous scheduler paths.

`uv run python tools/verify_m73_bosch_map_gate.py` воспроизводит два свежих
read-only projects; isolated temporary scriptPath исключает влияние
незавершённых Java edits других RE задач. `--reuse` проверяет SHA,
factory bytes, summaries, source/control guards и повторяемость.

Точные scopes: 100 periodic unit invocations; три cold counter units;
один CAC leaf; 150 enable-prefix units; три отдельных scheduler scenarios
на project. Ни одно число не объявлено количеством аппаратных испытаний.
Финальные файлы: один native/CFG artifact, result manifest, negative
PRIOR controls и этот отчёт. Промежуточные попытки не поставляются.

Следующий содержательный шаг при продолжении — валидный upstream/IRQ и
peripheral completion contract, сохраняя explicit DIVLU-unknown boundary.
Пока positive full selected-consumer path, physical purpose/units и
edit/save scope остаются не установлены.
