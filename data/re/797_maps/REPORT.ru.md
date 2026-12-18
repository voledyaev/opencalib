# 42 word profiles: safety report compact 1D catalogue

[English](REPORT.md) · Русский

Для всех 42 canonical word profiles собраны **2745 compact 1D maps** по
**3420 собственным callsites**. В каждом исходном файле до `B0000` найден
ровно один полный **116-byte helper**, побайтово равный нативно проверенному
helper B120EQ16. Проверяется весь body и его SHA, не короткий prefix.

## Условия принятия

`tools/build_797_maps.py` требует собственные factory SHA и canonical ID
из `guardmanifest_all.json`, подтверждённый word profile и совпадение полного
helper. Каждый caller содержит собственные descriptor offset/page, допустимую
argument-preserving загрузку input и вызов именно этого helper; code guards
защищают полный helper и весь соответствующий callsite. r12/r13 не считаются
сохранёнными по одному соседству инструкций.

Приняты только inline u8 count/axis/values с count 2..48 и известными EXTP
pages. Проверены размеры, границы образа, отсутствие перехода через EXTP-page
и пересечения с checksum descriptors `B7800..B7AFF`. У всех опубликованных
осей stock values строго возрастают. Эти проверки пройдены на всех 42 inputs:
**0 page crossings, 0 checksum overlaps, 0 omitted candidates**.
Неизвестные аргументы/диапазоны/размеры исключаются с явной причиной.

Structural `trust=checked` означает эту байтовую привязку, не физическое
назначение карты. `purpose_trust=unknown` и необходимость подтверждения
(`maps.needs_confirm`) сохранены. Собственные callers проверены статически;
они не объявляются нативно исполненными для каждого нового образа.

## Раздельный reference checksum status

У 34 исходных файлов checksum table совпадает с расчётом, у восьми — нет.
Это не скрывается за structural trust: `_meta.reference_checksum_matches`
явно равен `False` для восьми, а `reference_checksum_status` и
`reference_checksum_differences` сохраняют оригинальные indices и actual
stored/calculated values из измеренного factory reference. Builder сверяет
эти результаты, не нормализует исходный BIN и не выдаёт host repair за
native stock proof. Входной checksum status и runtime предупреждения не
подменяются успешностью структуры карты.

## Scope и сохранённые каталоги

Все 42 имеют только 1D расширение. Единственная 2D остаётся собственной
ранее проверенной картой B120EQ16; на остальные 41 профиль она не переносится.
Массивы, форматы и guards исходных пяти каталогов сохранены, добавлена
reference-checksum metadata. Alias 22XC052S/33XCO305 не создают отдельные
canonical versions; B1C02Q05/B174DR04 не включаются по ярлыку семейства.

Новые regression tests проверяют 37 дополнительных профилей: собственный
helper tail и caller pointer mutation блокируют edit до изменения данных/лога;
обычный map edit/save/reopen сохраняет canonical ID и даёт согласованную КС.
Исходные stock-файлы остаются неизменными. Повторная сборка воспроизводит JSON.

Targeted run:

```sh
uv run pytest tests/test_all_word_profile_maps.py tests/test_additional_797_maps.py tests/test_b120_maps.py -q -rs
```

**151 passed, 0 skipped (7.48 s).** Код, tests и каталоги после этого прогона
не менялись. Полный suite координатора: 440 passed, 0 skipped; build/wheel
inspection: 51 каталог, 4186 maps, без BIN/private artifacts.

Аппаратная корректность, единицы, физический эффект и достижимость inputs
не подтверждены. Shared core/README/DB/registry в этой работе не менялись;
новые внешние данные и записи в исходные образы не выполнялись.
