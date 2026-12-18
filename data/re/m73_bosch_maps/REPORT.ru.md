# M73 Bosch: consumer-bound read-only tables

[English](REPORT.md) · Русский

Этот отчёт описывает нативные срезы I373DB04 и A308DA01. Актуальный
30-file / 7-group product contract и точное inline/mirror ownership:
[../m73_bosch_map_groups/REPORT.md](../m73_bosch_map_groups/REPORT.ru.md). Это структурное и
арифметическое offline-доказательство, не аппаратная проверка. В продукте
доступен строгий заводской read-only просмотр четырёх таблиц; запрет fix/save
сохранён. Все адреса ниже — физические смещения
в 0x90000-байтовом образе, диапазоны с исключённым правым концом.

## Установленные четыре таблицы

| ПО | Вид | Индекс r8 | Descriptor | Размер | Values raw16 LE | Axis descriptor → breakpoints |
|---|---|---|---|---|---|---|
| I373DB04 | 1D | 009A | 603D2 | 16 | 73D3A | 5BC9C → inline 5BCC2 (mirror 7160A) |
| I373DB04 | 2D | 0641 | 684F2 | 8×8 | 7B978 | 5CBC0 → inline 5CBE6; 5CC48 → inline 5CC6E |
| A308DA01 | 1D | 0126 | 6BE7E | 17 | 851E2 | 68336 → inline 6835C (mirror 81A18) |
| A308DA01 | 2D | 064E | 7341C | 8×8 | 8BB28 | 685C6 → inline 685EC; 6864E → inline 68674 |

Назначение, физические единицы и физические сигналы этих таблиц неизвестны.
Это не перенос разметки I303/A303. Первая ось I373DB04 в raw unsigned-виде
оборачивается через 65535; signed16-порядок и арифметика реального helper
проверены нативно, поэтому unsigned monotonicity нельзя использовать для её
отбраковки. Значения таблиц сохраняются как raw16, без угаданной шкалы.

## Resolve и layout

I373DB04 initializer 19382..193D6 записывает 0005:9038 в RAM E676/E678 и
нулевой relocation byte E67A. A308DA01 initializer 1935E..193AA записывает
0006:2548 в E674/E676. Это **segment:offset**, не ST10 page<<14.
Lookup 5A3A / 2D3EA умножает r8 на четыре и возвращает pointer pair
`table_base + 4*r8`. Собственные pointer slots и байты загрузки индекса/CALLS
проверяются. RAM-выбор не выдуман: initializer реально исполнен до каждой
нативной пробы. Alternate selector 189B8 в A308DA01 допускает другую базу
0006:4D18; контракт этих четырёх записей относится к выбранной initializer
базе 62548, а не ко всем runtime-состояниям. I373 selector использует ту же
59038 при двух состояниях E35C/E35E, но relocation/DPP может отличаться.

Descriptor 1D: word +6=1; word +E=count; segment:offset axis descriptor +12;
segment:offset cached packed axis +16; segment:offset values +1A.
Descriptor 2D: word +6=2; word +E=nX; word +10=nY; axis descriptor pairs
+14/+18; packed RAM pairs +1C/+20; values pair +24. Данные — x-contiguous,
адрес слова `values + 2*(y*nX+x)`, stride строки `2*nX`.
Служебные поля не объявлены физическими типами/единицами.

Axis descriptor: packed output pair +C; word +10=bucket step; signed word
+14=first, +18=last; word +1C=N-1; вторичный output pair +1E; mirror breakpoint
pair +22; actual word-axis helper читает inline descriptor+u16(+6). Из helper следует также отдельная byte lookup LUT по offset +A
от descriptor. JSON охраняет header, breakpoints и реально индексируемую
LUT раздельно; похожего вида массива недостаточно для принятия descriptor.

## Исполненная цепочка

Map callsites I373DB04 2164C/2001A, A308DA01 69FA/201E6 исполняют настоящий
MOV r8,#index; CALLS dispatch. Dispatch 6BC0 / 2E1DA вызывает lookup и
ветвится по descriptor+6. 1D helpers 669A..66E6 / 2DD08..2DD48, 2D helpers
6736..67D8 / 2DD8C..2DE22 извлекают индекс из старшего байта RAM-слова и
долю /256 из младшего, возвращают raw16 r4. Signed16 разность и округление
через сдвиг проверены независимым integer-моделем, включая отрицательные
значения 2D (например FFFB), а не только постоянные таблицы.

На каждом образе 120 нативных packed-input случаев: low/interior/high
ячейки и доли 0/1/128/255, 2D также по второй оси. Снимок всего образа
до/после совпадает вне FE00..FFFF (моделируемые SFR/регистры).
Дополнительно I373DB04: 48 signed-axis boundary случаев настоящего
44276→6002, затем явный PC-gap к 2164C→6BC0. A308DA01: 51 boundary случай
непрерывно 69F2→2D7E6→69FA→2E1DA→6A02. Проверены каждая точка оси и ±1,
выход r4 и полный 64 KiB high RAM: меняются только четыре байта cache
packed/index+исходный input. Получение входного r9 из датчиков не исполнено.

2D signed-axis→packed→lookup закрыта на обоих образах по **81 случаю**:
по каждой оси first/middle/last и ±1, включая saturation за обеими границами.
I373DB04 actual axis call slices 2798C (index 19) и 2B766 (index 1A), затем
2001A (index 641). A308DA01 27F8E (index 1A), 2A766 (index 1B), затем
201E6 (index 64E). Каждая axis slice — настоящий MOV r8,#index + CALLS
word-input helper 6002 / 2D7E6. Между этими тремя реальными slices явные
PC-gap; изменение входного r9 выполняется перед каждым axis caller.
Все native helper bodies исполняются целиком. High RAM 64 KiB отличается
ровно в двух четырёхбайтовых cache records: I373 F0064/F0068, A308
F0068/F006C. Каждая содержит packed index/fraction и исходный signed16
input. ROM совпадает до/после вне SFR FE00..FFFF. Результат r4 совпадает
с независимой signed-difference bilinear-моделью, включая отрицательные
raw16 значения таблиц. По **240 packed + 99 1D-axis + 162 2D-axis = 501**
нативному случаю на двух образах вместе; CPU sanity отдельно 84 случая.

Точные selected-table bindings:

| ПО | index | slot (base+4*index) | pointer |
|---|---|---|---|
| I373DB04 | 0002 | 59040 | axis 5BC9C |
| I373DB04 | 0019 | 5909C | axis 5CBC0 |
| I373DB04 | 001A | 590A0 | axis 5CC48 |
| I373DB04 | 009A | 592A0 | 1D 603D2 |
| I373DB04 | 0641 | 5A93C | 2D 684F2 |
| A308DA01 | 0014 | 62598 | axis 68336 |
| A308DA01 | 001A | 625B0 | axis 685C6 |
| A308DA01 | 001B | 625B4 | axis 6864E |
| A308DA01 | 0126 | 629E0 | 1D 6BE7E |
| A308DA01 | 064E | 63E80 | 2D 7341C |

У 2D nX=nY=8, режим dispatch (+6)=2, observed type word (+4)=2,
элемент 16 бит, row stride 16 bytes. У обеих 1D observed type word тоже 2,
режим dispatch=1; значения этих служебных слов не обобщаются на другие types.
Saturated last index имеет fraction=0, но helper всё равно заранее читает
соседние слова. Поэтому `consumer_read_guard` охватывает ещё 2 байта за
1D values и 18 байт за 8×8 values; это фактический lookahead-read envelope,
**не дополнительные ячейки карты и не разрешение их редактировать**.

CALLS/RETS соединяются явным проверяемым PC-мостом; PUSH/POP — ограниченной
логической парой для двух известных helper. EXTS и actual DPP SFR читаются
callback-моделью. Четыре special MOV Rn,[Rn] имеют exact-PC callbacks;
последующий CMP/SUB перезаписывает flags до их использования. NOP callback
ничего не делает. Реальные аппаратные stack/interrupt/periphery этим не
проверены. 42 move/PSW controls на каждом запуске — отдельный CPU sanity
check, не доказательство всей ISA.

## Карта ownership и CRC

В I373DB04 **реальный код выше 70000** включает:
8A554..8A58C (CRC updater), 8C4CA..8C53A, 8D20C..8D25A,
8DD24..8DD3C, 8E148..8E152 (startup-referenced bodies).
Между 70000 и полем CRC находятся и доказанные табличные данные 7160A,
73D3A, 7B978, и этот код. Следовательно, «>=70000 — calibration» неверно.
В A308DA01 выбранные helpers расположены 2Dxxx/2Exxx, один отдельно
проверенный body 6013C..60154; отсутствие другого кода выше не установлено.
Descriptor 7341C и values 851E2/8BB28 принадлежат только разобранным чтениям.

Application CRC field I373DB04 8E26C..8E270, tail 8E270..90000 (7568 bytes).
A308DA01 field 8FADC..8FAE0, tail 8FAE0..90000 (1312 bytes).
Fields BE, ранее установленная CRC нормализует 8000..17FFF нулями.
Поле и opaque tail имеют собственные guards. Tail не объявлен калибровкой,
CRC-ignored window не объявлено свободными данными. CRC здесь только
проверена существующим read-only модулем, updater повторно не испытывался.

## Воспроизведение и пределы

`uv run python tools/audit_m73_bosch_maps.py` импортирует два образа в
временные read-only Ghidra projects, проверяет SHA относительно предыдущего
boot-аудита, исполняет CFG/native проверки и обновляет JSON/listings.
`--reuse` заново сверяет сохранённые listings/guards с образами без Ghidra.
Полные direct CFG bodies перечислены в JSON вместе с CALL edges и exact
range SHA256. Calls не считаются разобранными транзитивно; unresolved
callees остаются явными строками. Root 44276 — suffix внутри caller,
не заявленная граница функции. Нет global ownership partition.

`tools/build_m73_bosch_maps.py` проверяет эти четыре exact-profile записи:
base initializer, table slot, index/CALLS, полные helper CFG guards,
descriptor/axis/LUT/data/CRC-tail guards и замороженные native reports.
Два каталога имеют `bosch_indexed_readonly`, полный SHA заводского образа
и собственные guards. Общий engine показывает raw16 значения и знаковые
оси; purpose и units неизвестны. Запись через plan/set_map и CLI --force
отклоняется. Изменение полного образа закрывает заводской контракт.
Layout не перенесён на остальные 28 профилей по сходству ID.
В 2D строки display X соответствуют native Y, столбцы display Y — native X:
байты не транспонируются, порядок задан явно в metadata.
Проверки: `tests/test_m73_bosch_maps.py` и `tests/test_m73_crc_adapter.py`.
Для полного
runtime-контракта всё ещё нужны реальное расписание двух axis producers,
возможность смены table base/relocation и прерывания между producer и lookup.
Эти конкретные пробелы не мешают guarded factory read-only экспозиции,
но не позволяют разрешать запись или объявлять физическую функцию карты.
