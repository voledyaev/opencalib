# I327RC07 / I327RA01: limited pre-tail checkpoint

[English](CHECKPOINT.md) · Русский

Scope: stop сразу после первого diagnostic CALLS, **до tail и RETS**.
Этот файл не описывает результат полного возврата. Актуальный full-function
результат с условной200-window очисткой находится в [REPORT.md](REPORT.ru.md).

У обоих образов найден и исполнен собственный producer четырёх raw counters.
В выбранном CFG он **сам вызывает diagnostic routine**, поэтому путь
input bytes→raw increment→capture→monitor-state write не требует
исследовательского PC-перехода между producer и diagnostic.

На каждом прошли **66 producer controls +121 state-history visits +42 CPU
controls**, всего **458** на двух образах. Raw counters в event histories
начинаются с0 и набираются реальным кодом; значения38/39 туда не инъецируются.
Физическое происхождение event bytes и полный цикл вызывающей функции ещё
не доказаны. Off recipe/trust/product/source/docs не менялись, BIN не пишутся.

## Собственные образы, CFG и граница исполнения

| ПО | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

SHA сверяются с inventory, новым `native_layouts.json`, предыдущим downstream
binding и импортированными Ghidra bytes. Сохранены SHA собственных prologues,
всего исследуемого prefix, полного diagnostic callee, CALL instructions,
ROM mask/thresholds. Предыдущий binding дополнительно защищает полный
callee, его калибровки и все четыре таблицы DTC. Каждый listing byte
сопоставляется с исходным файлом.

| Поле | I327RC07 | I327RA01 |
| --- | --- | --- |
| Реальный function entry | 51FFA | 51CAE |
| Прямой caller | 1CC7C | 1C9AE |
| Исполняемый prefix entry после prologue | 52004 | 51CB4 |
| CALLS diagnostic | 520B6→51AA0 | 51D66→51754 |
| Stop после возврата из CALLS | 520BA | 51D6A |

Адреса hex. Prefix: полный CFG **182 байта/51 инструкция**, все его branches
до stop. Callee: полный CFG **1014 байт/288 инструкций/4 RETS**. Неожиданные
CALLS/computed flow отклоняются. CALLS/RETS bridge проверяет реальные bytes и
собственный target, аппаратный call stack не исполняется.

**Это не вся event function.** Её prologue и хвост начиная с520BA/51D6A
не исполняются. Prologue отдельно найден, привязан к собственному caller и
защищён SHA: RC07 сохраняет четыре регистра и выделяет stack local, RA01 —
три регистра. Probe начинает после него с известным r0, callee в этом scope
не требует исследовательской подмены аргументов. В histories PC вновь
ставится на prefix entry; хвост, epilogue и настоящий scheduler между
посещениями пропущены. Дальнейшее изменение состояния этим хвостом неизвестно.
Измеренные monitor words — checkpoint после настоящего CALLS, не итог
полного прохода ECU function или аппаратного цикла.

## Реальный producer и ROM input

На обоих prefix вычисляет u8:

```
F44D0 = (F4450 | F4446) & ROM[603F2]
```

Stock ROM603F2=FF. Это AND-mask, не числовой порог и не маска DTC monitors.
Назначение F4450/F4446 до entry не установлено: они выступают входными bytes
эксперимента, а не объявлены оборотами, ускорением или событием сгорания.
**F4446 и monitor state F0446 — разные RAM адреса/EXTP pages.**

Далее читается mode byte F4593. При соответствующем set bit masked input
увеличивается ровно один u16 counter:

| Mode | Bit input | I327RC07 increment | I327RA01 increment | Raw counter |
| --- | --- | --- | --- | --- |
| 0 | 0 | 5204C | 51CFC | F46D0 |
| 1 | 1 | 5206E | 51D1E | F46D2 |
| 2 | 2 | 52090 | 51D40 | F46CC |
| 3 | 3 | 520B2 | 51D62 | F46CE |

Инструкция `SUB [counter],FFFF` даёт увеличение modulo65536, не saturation:
отдельно измерен wrap FFFF→0. Даже input0F не увеличивает четыре counters
за один visit: выбирается один текущим mode. Upper input bit80 не является
одним из этих четырёх increment bits.

При input mask0 callee вызывается сразу; при nonzero input и mode0..3 —
после выбранной ветви; при nonzero input и проверенном invalid mode4 CALLS
пропускается. Это точное наблюдение этой ветви, не утверждение о всех
возможных значениях/назначении mode.

50 controls проверили modes0..4, отсутствие/совпадение/несовпадение input bit,
0F/80 и каждый источник OR по отдельности. Ещё12 controls изменяли **только
emulator ROM mask** на0/1/80 при inputFF и четырёх valid modes; четыре
контроля подтвердили wrap. Эти значения — проверка причинной связи AND,
не предлагаемая правка прошивки или отключение диагностики.

Во всех66 случаях capture inhibit FD1C.12 был1: реальный producer всё равно
увеличивал raw counter при подходящем input bit. Таким образом inhibit
**не прекращает это образование raw counts**, хотя callee не захватывает их.

## Native события → snapshot → monitor states

Полный callee и собственная раскладка проверены предыдущим downstream probe
и защищены здесь. Текущий `dtc.find_layout/read` снова проверяет маску и все
четыре таблицы. State array F0400, mask694EF,62 записи. Индексы:
35=P0300/P0363;36=P0301/P1301;37=P0303/P1303;38=P0304/P1304;
39=P0302/P1302. Два кода общего индекса — варианты перевода, не одновременная
запись обоих DTC. Бит0200 рассматривается как реальный state bit, не как
подтверждённый persistent DTC/MIL/hardware effect.

В histories выбран один настоящий producer, mode0/input bit0.
Все raw counters и snapshots изначально0. Другие разрешающие inputs:
FD1C.12=0,FD04.3=1,FD46.10=0,FD4E.2=0,FD68.5=0,F0456=0,
ready-summary FD44.6=0, fault-visit byte F4591=5.
Начальный capture-window counter F458C=1000−N задаётся до первого visit;
далее он изменяется только исполненным кодом. Из ROM читаются:

- 60476=1000, u16: момент capture window;
- 6047E=38, u16: порог суммы snapshot для проверяемого0200-path;
- 6047C=5, u8: следующий fault-visit gate, исходный5 увеличивается native кодом.

Результаты двух histories:

| Native input visits | Raw0 в конце | Snapshot0 /total | State35 | State36 |
| --- | --- | --- | --- | --- |
| 38 | 0 | 38 | 1040 | 1050 |
| 39 | 0 | 39 | 1240 | 1250 |

State words hex, исходные1040/1050 сохраняются, при39 добавляется0200.
Перед последним capture raw0 последовательно равен1..N−1; snapshot остаётся0.
Другие raw counters остаются0, другие monitor words не получают0200.
Это native вычисление event counts и snapshot, а не подстановка counts100
из предыдущего downstream эксперимента. Между visits RAM counters,
snapshot, window и monitor state не восстанавливаются.

## История backlog при inhibit

39 visits с mode0/input1 и **FD1C.12=1** начинают с raw0=0, window999.
Native producer набирает raw0=1..39, callee оставляет snapshot0/window999,
state35 остаётся1040. Затем меняются только внешние inputs: event bytes
становятся0, inhibit снимается. Следующий настоящий CALLS:

- захватывает raw39 в snapshot39 без нового increment;
- обнуляет raw0;
- ставит state35=1240 и state36=1250.

Это ещё одна измеренная граница роли inhibit: он замораживает capture,
но накопленные raw values могут быть обработаны после его снятия.
Как долго/с какими реальными flags это состояние живёт в целом ECU,
не установлено, поскольку хвост event function и scheduler не исполнены.

## Mode участвует и в capture gate

В prefix modes1/3 тоже имеют собственные increment writers, но diagnostic
capture допускается при F4593=0/2. Поэтому отдельные четыре visits проверили
history mode1,1,1,0: первые три input-bit1 visits набирают raw1=3 без
увеличения window999; четвёртый с mode0/input0 захватывает snapshot1=3,
raw1 становится0. Raw values и snapshots между этими visits не инъецируются.
Назначение этого mode как физического номера цилиндра/фазы не утверждается.

## Остаток и интеграционные ограничения

Главный upstream blocker теперь конкретен: writers F4450/F4446 и происхождение
F4593 не исполнены, их физическое значение неизвестно. После native checkpoint
также остаётся настоящий function tail520BA/51D6A с дальнейшими routines,
а не только ещё один неизвестный caller. Он может менять последующие flags,
счётчики и диагностическое состояние; full-function итог здесь не доказан.

Для продукта нельзя приравнивать FD1C.12 к полному прекращению raw event
accounting или отсутствию последующей диагностики. ROM603F2 — измеренный
u8 AND-mask в одном producer, из него не следует полный off recipe.
Четыре counter bindings установлены кодом, но полного end-to-end threshold
history здесь достаточно только для одного mode0 producer на каждом образе;
на прочие I/A327 native результат автоматически не переносится.

## Воспроизведение

```sh
uv run python tools/verify_m73_327_events.py
```

Пишутся только own JSON и listing/guards в этой папке. Breakdown на образ:
66 controls +38/39 threshold visits +39 inhibited visits/1 release visit
+3 mode1 visits/1 capture visit =187 native, плюс42 CPU controls.
`--software I327RC07` ограничивает один образ; `--inspect` пишет отдельный
`*.inspect.json` и не перезаписывает native evidence. Заводские BIN,
product/source/shared core/docs и Ghidra installation не изменяются.
