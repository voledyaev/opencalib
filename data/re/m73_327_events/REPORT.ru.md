# I327RC07 / I327RA01: raw events через полную event function до RETS

[English](REPORT.md) · Русский

Реальный tail исполняется на каждом новом state-history visit: от собственного
function entry через все выбранные branches/callees и epilogue до top-level
RETS. **RC07:336 полных возвратов +42 CPU controls; RA01:136 +42. Всего556
проверок прошли.** Исходные образы, product/source/shared core/docs и trust
не менялись; BIN не создаются.

Полные прогоны подтверждают накопление raw при заданном inhibit и capture
после его снятия **в проверенных условиях**. При этом tail не пустой:
он добавляет0003 в исследуемые monitor words и содержит второй capture/reset
path, который при определённых inputs очищает raw. Неограниченное сохранение
backlog или полный аппаратный эффект не утверждаются.

## Образы и собственные полные CFG

| ПО | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

| Поле | RC07 | RA01 |
| --- | --- | --- |
| Main entry..конец, исключён | 51FFA..52866 | 51CAE..526F2 |
| Main code /instructions /RETS | 2156 B /653 /1 | 2628 B /787 /1 |
| Прямой caller | 1CC7C | 1C9AE |
| Call-graph closure | 6 функций /10 CALLS sites | 5 функций /8 CALLS sites |

Адреса hex. Декодированы все статические branches/fallthrough и все прямые
callee bodies до всех RETS; computed flow/неожиданные calls отклоняются.
Main prologue, сохранение регистров, stack locals и epilogue исполняются.
После каждого visit r0 возвращается кA000. В середине main/tail/callees
исследователь не меняет RAM, flags, mode или PC; исключение — явная модель
**реальных CALLS/RETS** с проверенными targets и стеком return-PC в probe.
Аппаратный call stack не заявлен исполненным.

Полные callees:

| RC07 | Размер /инструкции /RETS | RA01 | Размер /инструкции /RETS |
| --- | --- | --- | --- |
| 2FE1C..2FEAA | 142 /62 /3 | 2FDEE..2FE7C | 142 /62 /3 |
| 51826..51AA0 | 634 /185 /1 | эта обработка включена в main | — |
| 186B4..18780 | 204 /72 /2 | 186AC..18778 | 204 /72 /2 |
| 51AA0..51E96 | 1014 /288 /4 | 51754..51B4A | 1014 /288 /4 |
| 51E96..51FFA | 356 /94 /1 | 51B4A..51CAE | 356 /94 /1 |

`event_flow/native_layouts.json` фиксирует собственные SHA main, всех callees,
обоих descriptor/axis/data bindings и существенных ROM gates; весь factory
SHA привязывает остальные ROM operands. Список CALLS targets закреплён и
сверяется в Java до native histories. Все listing bytes проверены обратно
по образу. Ни равенство128-byte prefix, ни первое встреченное RETS не
используются как доказательство полного тела.

u16 lookup helper использует ранее измеренный backend callback
`c166_switch_load`: собственные PC/EXTP, opcode и следующий8-byte sequence
проверяются. Ghidra installation не меняется; аппаратная корректность всей
C166 модели не доказана.

## Что вычисляется native

В начале main:

```
F44D0 = (F4450 | F4446) & ROM[603F2]   // stock u8 mask FF
```

Mode F4593=0/1/2/3 выбирает input bit0/1/2/3 и u16 raw counter
F46D0/F46D2/F46CC/F46CE. Проверенные increments имеют wrap modulo65536,
а не saturation. F4450/F4446 задаются как входные bytes; их физическое
происхождение до main не исследовано. F4446 — другой EXTP page, чем
monitor word F0446.

Main сам вызывает первый diagnostic capture routine. При разрешающих
mode0/2 и FD1C.12=0 тот увеличивает F458C до ROM60476=1000, захватывает
raw в F4586/F4588/F4582/F4584 и суммуF458A, затем может установить0200
в state35..39. При FD1C.12=1 capture пропускается, но increments в начале
main продолжаются. За CALLS исполняются остальные ветви main, второй
capture/reset routine, дополнительные monitor handlers и epilogue.

Собственные коды индексов по текущему parser и предыдущему native translator:
35=P0300/P0363,36=P0301/P1301,37=P0303/P1303,38=P0304/P1304,
39=P0302/P1302. Два кода одного индекса — варианты перевода, не одновременная
запись обоих DTC. Изменение monitor word не объявлено persistent DTC/MIL.

## Histories после полной функции, а не после первого CALLS

Raw counters и snapshots изначально0. Начальный primary window F458C=1000−N
задаётся до первого visit; дальше native код сам увеличивает его и
сбрасывает. Event input bit0 постоянно1, mode0. На каждом visit исполняется
весь main до своего RETS без пропуска tail.

| Native events | Raw0 после полного возврата | Snapshot0 /total | State35 | State36 |
| --- | --- | --- | --- | --- |
| 38 | 0 | 38 | 1040 | 1050 |
| 39 | 0 | 39 | **1243** | **1253** |

State words hex. ROM6047E=38 и ROM6047C=5 участвуют в измеренном0200-path;
fault-visit byte F4591 изначально5. Tail добавляет также bits0003, поэтому
pre-tail слова1240/1250 нельзя выдавать за результат полного main.
До последнего capture raw0 равен1..N−1, snapshots остаются0. Другие raw
counters остаются0 и другие monitor words не получают0200 в этих histories.

При inhibit1, window999 и clear прочих reset inputs 39 полных visits дают
raw0=39, snapshot0=0, state35=1040. Снятие inhibit и event input0 на следующем
полном visit даёт raw0=0, snapshot39, **state35=1243** и state36=1253.
Raw/window/snapshot/monitor state между visits не reinject.

История mode1,1,1,0 также повторена целиком: три native increments дают
raw1=3; после перехода на mode0/input0 native capture даёт snapshot1=3 и
raw1=0. Все промежуточные mode/event inputs и конечные результаты сохранены
в own JSON. Это условный механизм функции, не расписание ЭБУ.

## Tail действительно может очистить raw: второе окно200

Второй callee —RC07 51E96..51FFA /RA01 51B4A..51CAE — имеет отдельный
счётчик **F44BE**. Его собственный writer:

| Поле | RC07 | RA01 |
| --- | --- | --- |
| Native increment F44BE | 51EFA | 51BAE |
| ROM compare input | u8 603F3=200 | u8 603F3=200 |
| Primary counter, другой механизм | F458C /ROM60476=1000 | F458C /ROM60476=1000 |

При mode0/2 и inhibit0 native writer увеличивает F44BE, сравнивает на
**равенство200**, затем сбрасывает второе окно. Если дополнительно
FD68.5=1 либо F0456.0=1, reset-ветвь обнуляет raw counters. При других inputs
выполняется иной capture path. При inhibit1 этот callee не увеличивает
F44BE и не проходит этот reset gate. Это конкретные branches данного CFG,
не обещание отсутствия прочих внешних reset routines.

12 полных controls на каждом образе используют до entry:

- F44BE=198/199/200, чтобы native сравнение увидело199/200/201;
- FD68.5=0/1, inhibit=0/1, mode0, F0456=0;
- primary F458C=0, чтобы первый capture1000 не скрыл эффект tail;
- raw counters0, event input1: raw1 создаёт native producer до проверяемого clear.

Результат при inhibit0:

| F44BE до entry | Значение при compare | F44BE при RETS | Raw0, FD68.5=0 | Raw0, FD68.5=1 |
| --- | --- | --- | --- | --- |
| 198 | 199 | 199 | 1 | 1 |
| 199 | 200 | 0 | 1 | **0** |
| 200 | 201 | 201 | 1 | 1 |

При inhibit1 F44BE сохраняет исходное значение и raw0=1 во всех шести
controls. Инъецировались **только начальные** F44BE и reset flags; compare,
raw increment, clear и полный return исполняются native. Ветка F0456.0
присутствует в полном listing, в этих12 controls она зафиксирована0.

### Один полный200-visit positive control без инъекции ready counter

На RC07 F44BE начат с0, FD68.5=1, inhibit0, mode0, event bit0=1.
Исполнены200 полных вызовов. На каждом1..199 raw0 и F44BE равны номеру
visit; на200-м tail реально обнуляет оба. На выходе:

```
raw0=0, F44BE=0, primary F458C=200, snapshot0=0
```

Первое окно1000 ещё не достигнуто: clear принадлежит именно второму
механизму. Счётчик200 не подставляется непосредственно перед clear.
Поэтому вывод о backlog ограничен gates/inputs: tail может удалить raw
до первого capture1000, а не только сохранить их до снятия inhibit.

## Inputs и границы доверия

Кроме явно меняемых mode/event bytes/inhibit/reset flags, начальные inputs:
FD04.3=1,FD46.10=0,FD4E.2=0,FD44.6=0,F0456=0,F4591=5;
high RAM F0000..F7FFF и256-byte flags window перед inputs явно зануляются;
регистры r0=A000,r6=1234,r7=5678,r8=A55A,r9=4321,r14=0,r15=FFFF.
Дополнительные ROM lookups исполняются
с этими входами. CPU controls включены, stack balance проверяется при каждом
полном возврате. Статический CFG полон по прямым flows, но не каждый его
branch path покрыт histories. Другие входы могут дать другой результат.

Scheduler/caller conditions, writers F4450/F4446 и реальное происхождение mode
не исполнены. Полная **event function** здесь исполнена; весь ECU/controller
и аппаратный цикл не исполнены. Маски DTC, firmware recipes и physical units
из этих опытов не выводятся. Для остальных I/A327 этот proof не переносится.

## Воспроизведение и limited checkpoint

```sh
uv run python tools/verify_m73_327_event_flow.py
```

Full evidence: `event_flow/I327RC07.json`, `event_flow/I327RA01.json`,
`event_flow/native_layouts.json`. RC07:3 pilot +121 history +12 reset controls
+200 positive visits =336 полных returns; RA01:3+121+12=136. Плюс42 CPU
controls на образ. Это актуальный full-function результат.

Предыдущий after-CALL proof сохранён как **[CHECKPOINT.md](CHECKPOINT.ru.md)**,
исходные два187-case JSON и `verify_m73_327_events.py`. Они относятся строго
к checkpoint **перед tail**, а не к full return. Их458 проверок отдельно
не складываются с текущими556 как новый независимый полный proof.
`--inspect` пишет отдельный `*.inspect.json`, сохраняя native evidence.
