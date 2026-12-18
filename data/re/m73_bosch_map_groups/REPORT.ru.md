# M73 Bosch indexed tables: 30 factory snapshots

[English](REPORT.md) · Русский

Текущий каталог и все проверенные места вызова описаны в [отчёте о 5299 таблицах](../m73_bosch_catalog/REPORT.ru.md).

## Измеренный результат

Проверены все **30 файлов** из application-CRC registry, с native canonical
software, полной заводской SHA256 и совпадающей application CRC. Найдены
**семь групп полных байтов** initializer/lookup/dispatch/word-axis/1D/2D
helpers. На каждом представителе исполнены реальные axis CALLS и map CALLS:
9 случаев 1D и 81 случай 2D, входы first/middle/last и ±1.
Итого **630 native composition cases**, отдельно **14 source-discrimination
cases** и **294 move/PSW controls**. Все прошли. Это offline-доказательство
структуры и выбранных арифметических путей, не аппаратная проверка.

| Exact group | Файлов | Нативный представитель | Selected base | Lookup / dispatch / word axis | 1D / 2D |
|---|---:|---|---|---|---|
| 49df517641f007b2 | 15 | I373DB03 | 59038 | 5A3A / 6BC0 / 6002 | 669A / 6736 |
| e554afb8bc9090b2 | 6 | A308DA02 | 62548 | 2D3FC / 2E1EC / 2D7F8 | 2DD1A / 2DD9E |
| 58aa3209418f8ea0 | 1 | A3028RA01 | 62118 | 2D9C2 / 2E7B2 / 2DDBE | 2E2E0 / 2E364 |
| b7a2b6c533079987 | 1 | A3028RA01_v2 | 620C8 | 2D4D6 / 2E2C6 / 2D8D2 | 2DDF4 / 2DE78 |
| e2a36fd9295a5469 | 1 | A308DA01 | 62548 | 2D3EA / 2E1DA / 2D7E6 | 2DD08 / 2DD8C |
| 524c477b67f5fbdb | 4 | A308DB03 | 62118 | 2D45A / 2E24A / 2D856 | 2DD78 / 2DDFC |
| 665f93d015ca294e | 2 | A317DB04 | 59038 | 3D06E / 3E1F4 / 3D636 | 3DCCE / 3DD6A |

Группы определены по полным телам, **без нормализации CALLS/RAM operands**.
Разные адреса CALLS дают другую группу, даже если вычисление похоже.
Initializer тоже включён в key. Для оставшихся файлов доказано полное
побайтовое равенство шести тел своему нативному представителю по тем же
адресам; для каждого файла независимо проверены собственные base/index/
slot, descriptor/count/type/stride, реальные caller slices, axis cache
binding, inline/LUT/mirror, values/lookahead, CRC field и opaque tail.
Это **семь individual native representatives и строгий transfer на 23
файла**, не 30 индивидуальных нативных прогонов.

## Источник оси и исправление границы evidence

Word-axis helper фактически читает точки **inline**:
`axis_descriptor + u16(axis_descriptor+6)`; у исследованных записей offset
равен 26 hex. Pair +22 hex содержит pointer на отдельную ROM-копию этих же
точек. На всех 90 выбранных axis records (три на файл) копии равны побайтово.
Все coarse byte LUT buckets проверены статически: header extrema совпадают
с signed16 endpoints, каждый bucket указывает правильный интервал и не
пересекает внутреннюю границу точек. Guards охраняют обе копии и LUT.

На каждом из семи представителей выполнены две дополнительные RAM-only
пробы с реальным axis caller: изменение первой точки **mirror** не меняет
packed result; изменение первой **inline** точки меняет packed fraction
ровно по независимой модели. Изменения были только в памяти эмулятора,
файлы BIN не менялись. Поэтому текущие каталоги используют actual inline
адрес, а внешний pointer/mirror остаётся отдельным equality+byte guard.

Для исходных четырёх таблиц численные значения осей не изменились. Их
actual inline адреса: I373DB04 5BCC2 / 5CBE6 / 5CC6E; A308DA01
6835C / 685EC / 68674. Внешние равные копии: 7160A / 71B3A / 71B4A и
81A18 / 81ADC / 81AEC соответственно. Поле `axes.values` старых JSON в
`m73_bosch_maps/` обозначает внешний mirror; актуальный consumer-bound
источник записан здесь в `manifest.json`. Старые численные native results
остаются верны из-за доказанного factory byte equality; они не являются
самостоятельным доказательством чтения внешнего pointer этим helper.

## Нативная граница

Initializer реально исполнен перед каждым composition case, затем
сверяется RAM selected table base. Lookup использует `base+4*r8`, pointer
pair — segment:offset, не page<<14. Map descriptor +4 наблюдается равным 2;
+6 выбирает 1D/2D dispatch; +E/+10 задают counts. Значения raw16 LE;
2D X contiguous, `values+2*(nativeY*nX+nativeX)`, row stride 16 bytes.
Axes читаются signed16. Физическое назначение и единицы неизвестны.

Входной r9 внедряется перед каждым реальным axis caller. Между producer
slices и map slice стоят явные PC-gap. Полные helper bodies исполняются;
CALLS/RETS соединены контролируемым PC-мостом, PUSH/POP — ограниченной
логической парой, EXTS/DPP — callbacks по actual SFR. Special MOV callbacks
разрешены только в проверенных местах. Это не аппаратный stack/interrupt
или cold-boot proof. Полный 64 KiB high RAM отличается только в четырёх
байтах 1D cache или восьми байтах двух 2D caches. ROM совпадает до/после
native execution вне FE00..FFFF SFR. Возвращаемый r4 совпадает с независимой
integer signed-difference interpolation model, включая отрицательные
raw16 значения. Source-control overlays имеют отдельный явный scope.

Terminal packed index использует fraction=0, но helper заранее читает
соседние слова. Guard consumer read envelope включает ещё 2 байта для 1D,
18 байт для 8×8 2D. Они не отображаются как дополнительные cells и не
объявлены калибровкой. CRC tail остаётся opaque protected data. Наличие
кода выше 70000 уже доказано предыдущим аудитом; новая работа не превращает
70000..CRC в разрешённую область записи.

## Canonical variants и поставка

30 файлов имеют **26 canonical software IDs**. У A3028RA01, A373DA02,
I373DA02, I373DB04 по два разных factory SHA. У двух A3028 даже разные
полные layout groups. Их нельзя перезаписывать одним JSON по filename.

`manifest.canonical_variants` хранит все 30 `(canonical software, whole SHA)`;
`default_reference_files` — явный выбор reference по каждому canonical ID,
**не утверждение аппаратного primary по имени файла**. Product builder
создаёт 26 canonical JSON containers: 52 base maps и восемь дополнительных
map views в `_variants[fullSHA]` (итого 60 views / 30 factory snapshots).
Каждый variant — отдельный normal catalogue с собственными factory_only,
read_only, canonical metadata и обязательной expected_image_sha256 каждой
Map. Только exact hash selector выбирает variant; unknown hash не получает
разрешения чтения или записи. Default reference сохраняется без аргумента.

2D display X = native Y, display Y = native X: это согласует normal Map
row/column contract без транспонирования исходных bytes. `native_axis_order`
и interp_note делают соответствие явным. Purpose unknown, units пусты.

Builder замораживает SHA manifest и всех семи native inventories/source
controls, сверяет canonical ReadOnlyCRC, factory SHA/CRC, full CFG guards,
собственные pointers/layouts/axes/mirrors/LUTs/callers/data/field/tail.
Он ничего не пересчитывает и не меняет в образах. Product read-only
проверяет полный SHA и source guards до показа; plan/set_map/fix/save
остаются закрытыми, --force не разрешает запись.

## Воспроизведение и оставшийся scope

`uv run python tools/verify_m73_bosch_map_groups.py` строит инвентарь всех
30 и выполняет семь representative probes в временных read-only Ghidra
projects. `--nearest-only` исполняет I373DB03/A308DA02; `--reuse` проверяет
сохранённые native listings/guards и использует их, недостающие запускает.
Каждая listing row сверяется с текущим factory image. manifest содержит
шесть full CFG bodies с CALL edges на каждого представителя, их SHA,
individual/transfer status и отдельный source-control hash.

`uv run python tools/build_m73_bosch_maps.py` воспроизводит product catalogues
из frozen manifest; исходные BIN не меняются. Tests проверяют все 30
hash selections, typed inline axes/mirror equality и отказ записи, отдельно
неизвестный hash и реальный A3028 variant с иной layout group.

Не установлены реальные физические входы, scheduling/coherence осевых
cache words, interrupt interference и альтернативный runtime table base.
Не доказаны hardware effects, полная startup-проверка или safe edit scope.
Для I373DB04 [непрерывная ветвь инициализации и scheduler](../m73_bosch_map_flow/REPORT.ru.md)
исполняет обе задачи осей без PC-gap между ними. Выбранный 2D consumer
пропущен штатным gate F0CF4=0; следующий queued путь ждёт FF62.7.
Положительный scheduler→обе оси→2D store пока не установлен. PRIOR требует
явного проверенного model bridge, watchdog/time и периферия не моделируются.
Оставшийся шаг — источники разрешающего gate и реальное завершение I/O,
с собственными runtime inputs и проверкой свежести cache. Эти пробелы не мешают exact-factory
raw read-only view и не разрешают расширять её до редактора.
