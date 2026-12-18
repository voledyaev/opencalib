# I327RC07 / I327RA01: связь inhibit с диагностическим учётом

[English](REPORT.md) · Русский

На двух собственных заводских образах исполнена цепочка
**writer FD44.10 → producer inhibit/counter → захват счётчиков → биты состояний
мониторов P030x/P130x**. Проверено также использование ранее готовой сводки
при уже установленном inhibit. **107 native cases +42 CPU controls на образ,
всего 298, прошли**. Off recipe, физическое назначение входов и аппаратный
эффект не заявлены. Source/DB/product/shared core/docs не менялись.

## Образы, границы и собственные guards

| ПО | SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

SHA совпадают с inventory и предыдущими producer probes. Перед native
запуском `VerifyImage` проверяет загруженные байты. `native_layouts.json`
фиксирует SHA полных code bodies, собственных helpers и необходимых
калибровок, маски и всех четырёх таблиц DTC. Предыдущие producer bindings
дополнительно сверяются, а не считаются перенесёнными по prefix.

| Scope | I327RC07 | I327RA01 | Размер / инструкции / RETS |
| --- | --- | --- | --- |
| Diagnostic routine | 51AA0..51E96 | 51754..51B4A | 1014 B /288 /4 |
| Producer от источника old-state до записи barrier | 2C3DC..2C678 | 2C502..2C660 | late668 B /197; early350 B /108; stop до RETS |
| Producer source helper | 2FE1C..2FEAA | 2FDEE..2FE7C | 142 B /62 /3 |
| Producer gap helper | 55D66..55DFC | 55150..551E6 | 150 B /66 /3 |
| FD44.10 writer | 3D310..3D38C | 3D310..3D38C | 124 B /39 /3 |
| Index→DTC translator | 2E3DA..2E42C | 2E3AC..2E3FE | 82 B /28 /1 |
| Ограниченная byte-copy | 4E244..4E254 | 4DD90..4DDA0 | 16 B /4 |

Адреса hex, окончания исключены. CFG включает все прямые branches до всех
RETS, а не только линейный участок до первого возврата. Неожиданные CALLS и
computed flow отклоняются. Diagnostic entry имеет собственный прямой CALLS:
RC07 —520B6, RA01 —51D66; writer —1D4D2 и1D206 соответственно (последние
получены побайтовым поиском целевого CALLS, caller/расписание не исполнялись).
Все listing bytes сверяются обратно с собственным файлом.

CALLS/RETS producer helpers используют явные проверенные bridges; аппаратный
call stack не исполняется. Сохраняется прежний ограниченный callback
`c166_switch_load`: собственный PC, EXTP, opcode A8 22 и следующий 8-byte
sequence проверяются, MOV-load сохраняет flags, SUB исполняется. Установка
Ghidra не меняется; полного доказательства корректности всех C166 операций нет.

## Что читает результаты producer

Собственные producer outputs:

| Поле | I327RC07 | I327RA01 |
| --- | --- | --- |
| Локальный inhibit | FD8E.5 | FD8E.2 |
| Общая копия inhibit | FD1C.12 | FD1C.12 |
| Producer counter | A14A | A150 |
| Old-state barrier | FD8E.6 | FD8E.3 |

По используемой форме прямых bit instructions у обоих найдены девять
branch-readers FD1C.12. Среди них захват event snapshot, преобразование
числового вклада/предиката и служебная копия битов. Полнота отсутствующих
computed/word/indirect consumers не утверждается. В JSON сохранены все
найденные bit/operand candidates с точными байтами, а не только выбранный reader.

Выбранный полный diagnostic routine читает FD1C.12 и непосредственно меняет
состояния мониторов. Прямые word references A14A/A150 в проверенной форме
найдены внутри producer; из этого не следует неиспользование адресов другими
способами. Реальная downstream связь counter подтверждена композицией:
при входе601 и начальном producer counter0 snapshot не захватывается,
при том же входе и counter20 — захватывается и меняется monitor state.

У late barrier **также есть writer**: `2C674 BMOV FD8E.6,r8.12`.
У early —`2C65C BMOV FD8E.3,r8.14`. Late producer в этом пакете доведён
через этот writer; отсутствие writer в сокращённом диапазоне до2C626
нельзя трактовать как отсутствие обновления barrier в прошивке.

## Собственная раскладка мониторов и native перевод кодов

Использован текущий `opencalib.dtc.find_layout/read`, с проверкой всей маски
и всех четырёх таблиц/их собственных EXTP pages. Раскладка сопоставлена с
отдельно выведенной базой массива состояний из dispatcher code.

У обоих: state array F0400, mask694EF, count62, code tables
6960A/69688/69706/69784. Все пять mask bytes сейчас равны3.
**20 native переводов** исполнили собственный translator для индексов35..39
и всех четырёх selector ветвей (selectors1/2/4/0), включая FFFF/no-code.
Полученные native u16 совпали с каждой собственной таблицей.

| Индекс | State word | Кодовые варианты |
| --- | --- | --- |
| 35 | F0446 | P0300 /P0363 |
| 36 | F0448 | P0301 /P1301 |
| 37 | F044A | P0303 /P1303 |
| 38 | F044C | P0304 /P1304 |
| 39 | F044E | P0302 /P1302 |

Порядок индексов взят из своих таблиц: он не равен порядку цилиндров1..4.
Два кода одной строки — варианты перевода общего monitor index, не утверждение,
что оба DTC записываются одновременно.

## Захват новых counters и monitor state

На вход diagnostic routine подаются четыре RAM counters:
F46D0,F46D2,F46CC,F46CE. Источники этих значений до entry не исполнены.
Код суммирует их и при допустимом RAM mode F4593=0/2 проверяет FD1C.12.
При inhibit=0 увеличивается window counter F458C; при достижении ROM60476=1000
значения захватываются в F4586/F4588/F4582/F4584, сумма —F458A,
raw counters и window counter сбрасываются, устанавливается FD44.6.
При inhibit=1 эта capture-ветвь пропускается, raw counters и snapshot сохраняются.

Остальная часть routine продолжает исполняться. При FD04.3=1, FD46.10=0,
FD4E.2=0 и готовой сводке FD44.6=1 она рассматривает snapshot, использует
ROM6047E=38, ROM6047C=5 и другие условия, затем **OR 0x0200** в state35 и
соответствующие поканальные words. Выбранный контраст делает все эти другие
условия разрешающими. Номер/роль бита фиксируются как реальный state write;
он не назван подтверждённым сохранённым DTC, MIL, EEPROM или аппаратным решением.

40 cases пересекают inhibit, prior ready-summary, window999/998 и пять
структур входов: четыре one-hot по100 и четыре по100 одновременно.
Старый snapshot намеренно принадлежит **другому** каналу, чтобы различить
capture новых входов и потребление старой сводки. Независимо проверены все
пять state words с сохранением их исходных битов, snapshots/сумма,
обнуление либо сохранение raw counters и window counter.

Пример: новый raw channel0=100, старый snapshot channel1=100:

| Inhibit | Prior FD44.6 | Snapshot channel0 после | State35 | State36 | State37 |
| --- | --- | --- | --- | --- | --- |
| 0 | 0/1 | 100 | 1240 | 1250 | 1060 |
| 1 | 0 | 0 | 1040 | 1050 | 1060 |
| 1 | 1 | 0 | 1240 | 1050 | 1260 |

State words hex; исходные1040/1050/1060 сохраняются, добавляется0200.
Так inhibit блокирует новый snapshot, но не является полным запретом
использования ранее готовой сводки.

### Остаток получен предыдущим исполнением, не инъекцией ready flag

Два последовательных native вызова на каждом образе:

1. Inhibit=0, FD04.3=0: raw channel0=100 реально захватывается, FD44.6
   становится1, но reporting gate закрыт; state35 остаётся1040.
2. Меняются только внешние test inputs: inhibit=1, FD04.3=1 и новый raw
   channel1=100. **Snapshot и summary не reinject.** Код ставит0200 в
   state35/36 из старого channel0, state37 нового channel1 остаётся1060,
   новые raw100 не захватываются. FD44.6 после обработки снимается.

Это измеренный отложенный путь с реальным предыдущим writer summary.
Caller, период вызовов и физическая достижимость изменённых входов неизвестны.

## Композиция producer → diagnostic routine

20 дополнительных cases инициализируют все данные до producer, исполняют
полный исследуемый producer CFG и его helpers, затем переводят PC на
собственный diagnostic entry **без изменения RAM/flags между scopes**.
Это явная композиция двух участков; их реальный caller/scheduler не исполнен.

Для входов600/601 и начального producer counter0/20 при clear old permissions:

| F4062 | Начальный producer counter | FD1C.12 после producer | Snapshot | State35 |
| --- | --- | --- | --- | --- |
| 600 | 0/20 | 1 | 0 | 1040 |
| 601 | 0 | 1 | 0 | 1040 |
| 601 | 20 | 0 | 100 | 1240 |

Пять raw input patterns проверили реальные state35..39, не только один word.
Таким образом measured counter/inhibit участвуют в диагностическом учёте,
а не просто являются неиспользуемой локальной переменной.

## FD44.10: собственный writer и реальный альтернативный путь

Полный writer3D310..3D38C у обоих читает byte input F402A, ROM605C4=40,
ROM605C5=170, ROM605C0=1 и ROM605C2=700. Его собственный counter —
**A280 у RC07, A28C у RA01**. При40<F402A<170, разрешающих FD10.4,
FD44.9/.12, F402D, F0478.0 и FD04.0 counter до700 увеличивается,
а при уже достигнутом700 ставится FD44.10. Blocked path снимает флаг
и обнуляет counter. Физическое назначение/единицы входов и длительность
700 отсчётов не установлены.

18 cases проверили40/41/169/170, counter699/700/701 и каждый из шести
независимых blocking inputs: FD10.4=0,FD44.9=1,FD44.12=1,F402D=3,
F0478.0=1,FD04.0=1. Начальный FD44.10 был1 там, где требуется доказать снятие.

Ещё два контраста проходят **writer→producer→diagnostic** с одной исходной
RAM, без инъекции FD44.10 или состояния между scopes. Заданы F4062=600
(вне обычного окна), producer counter0 и разрешающие inputs writer:

| Начальный writer counter | FD44.10 writer | FD1C.12 producer | State35 diagnostic |
| --- | --- | --- | --- |
| 699 | 0 | 1 | 1040 |
| 700 | 1 | 0 | 1240 |

Это реальный stock-ROM источник альтернативного разрешения producer,
вплоть до monitor-state write при закрытом обычном окне. Три scope вызываются
исследователем в указанном порядке, не доказано, что scheduler ЭБУ вызывает
их с этим порядком/этими состояниями. Это не готовое отключение или доказанный
hardware bypass.

## Reason byte: различие адресного назначения late/early

У RC07 producer реально пишет F48E4; reader4E244..4E254 копирует его в F4941.
Пять byte controls0/1/55/80/FF это подтвердили. В composed cases значение
после producer также копируется после diagnostic без промежуточной инъекции.
Происхождение/формат внешнего транспорта либо диагностического пакета не
установлены: доказана RAM byte-copy, не wire protocol.

У RA01 по **тому же адресу F48E4** измерен другой поток: writer4DD90..4DDA0
копирует туда byte **из F0F3F**. В native producer350B нет RC07 reason writes.
Поэтому семантику late reason нельзя переносить на RA01 по совпадению адреса.
Это не доказательство отсутствия иных consumers/producer fields; назначение
RA byte-copy за пределами измеренного участка неизвестно.

## Границы доказательства и интеграционные выводы

Raw counters, modes, report gates и часть других RAM/flag inputs задаются
до entry. Их аппаратные источники и полный caller/scheduling chain не исполнены.
Проверенные state writes ещё не являются тестом dispatcher, записи DTC,
долговременной памяти или поведения двигателя. Маски ROM не менялись.
Не исследованы все indirect readers и не доказано отсутствие других ветвей.

Для продукта полезно сохранить две отдельные оговорки при будущем добавлении
I327 recipes: inhibit прекращает новый capture, но не гарантирует отсутствие
старого diagnostic update; writer FD44.10 может разрешить producer через
old-state path. Из600/5500 или одного counter нельзя выводить полный off
recipe. Родственные поля и reason labels должны иметь собственный binding;
RA01 F48E4 уже даёт конкретный контрпример переносу late роли по адресу.

Собственные producers raw counters F46D0/F46D2/F46CC/F46CE и полная
event function до RETS исполнены в [следующем контракте](../m73_327_events/REPORT.ru.md).
Tail добавляет собственные monitor bits и имеет условный reset raw;
этот downstream report сохраняет своё ограничение до diagnostic checkpoint.
Конкретный остаток: источники F4450/F4446/F4593, FD04.3/других gates,
scheduler этих routines и путь от0200 state
к записи/выдаче DTC. На остальные семь I/A327 этот downstream native proof
не переносится без своих bodies/layouts.

## Воспроизведение

```sh
uv run python tools/verify_m73_327_downstream.py
```

Результаты: два own JSON, `native_layouts.json`, данный report.
Финальный набор **107** native случаев на образ состоит из40
monitor contrasts,2 deferred visits,20 producer compositions,5 byte copies,
20 native translations,18 writer controls и2 triple compositions; плюс42
CPU controls. `--software I327RC07` ограничивает один образ. `--inspect`
пишет отдельный `*.inspect.json`, не заменяет native proof и не считается
исполнением. Исходные образы читаются, BIN не записываются и не публикуются.
