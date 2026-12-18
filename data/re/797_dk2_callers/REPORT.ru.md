# DK2 recipe → history → index33: ограниченное native-доказательство

[English](REPORT.md) · Русский

На B120EQ16 и B122HR91 завершены 174 сценария / 1740 посещений: 602 вызова dispatcher и 110 входов activation, без расхождения с независимой моделью. Проверены 3698 инструкций CFG по исходным байтам. Это исполнение собственного ROM в Ghidra Emulator, не аппаратный тест.

## Измеренный результат

Сравниваются исходные recipe bytes, только четыре class bytes и полный существующий рецепт (4 class + 18 app bytes), при **заводском source-selector=1**. Положительный результат имеет явную предпосылку: **liveWord33.bit0 заранее равен 1**. При service gate=1 цепочка history → scan → dispatcher(33) → activation → reply/serializer создаёт pending cache33 с классом3; actual buffer `048000000000` выбирается режимом7. liveWord становится `7003`. Это не доказательство создания события из FD52.

Контроль clean0: liveWord33=0, cache отсутствует. Даже при вызове dispatcher с `6002` activation не вызывается, cache не создаётся, bit0 остаётся0, буфер нулевой. Service gate=0 допускает вход activation, но не создаёт cache: состояние `6003`, буфер нулевой.

При cold/thermal0 первое срабатывание stock/classes — посещение9, full —8 на обоих профилях. На HR91 при thermal50 stock/classes не вызывают dispatcher за10 посещений (штатный threshold48), full вызывает на8 (threshold56). В положительных случаях с заранее установленным live bit0 полный рецепт **сохраняет активную запись index33**. EQ16 selector0 обходит этот raw thermal threshold. Старая history3 даёт вызов уже на1 при неактивном текущем producer; односторонняя history1 не даёт вызова за10 посещений.

Старые cached class0 и3 проверены отдельно: cached class сохраняется, confirmed запись выбирается режимом3 и даёт тот же buffer; режим7 её не выбирает. Это предварительно заданные cache controls. Classes-only и stock дают одинаковые результаты данной цепочки. Варианты class source0/1 и service gate0/1 проверены отдельно; вход activation не равен созданию записи.

Четыре изменяемых индекса —15,16,19,31; index33 не меняется: EQ16 `B9A1F=3`, HR91 `B99FA=3`. Собственные четыре LE report words index33 равны `0480` (EQ16 `BC404..BC40B`, HR91 `BC5DE..BC5E5`).

## Собственный код и границы исполнения

| Участок (end exclusive) | B120EQ16 | B122HR91 |
|---|---|---|
| app producer | 3C8B2..3C978 | 3E5FC..3E6D6 |
| history/scan | 4148C..414F8 | 4354C..435B8 |
| literal index33 CALL | 414E8 | 435A8 |
| dispatcher | 4559C..4565E | 475F8..476BA |
| activation | 448AA..44D34 | 46906..46D90 |
| reply | 463D0..46562 | 4842C..485BE |
| serializer | 4658C..4660E | 485E8..4866A |

App→history — явный PC bridge между двумя ограниченными входами, без подмены вычисленных outputs. От history через scan/dispatcher/activation исполняются собственные CALL/return пути; возвраты обработаны явными emulator bridges. Reply/serializer запускаются отдельным входом на полученном cache. Порядок scheduler и полный enclosing caller не доказаны.

Каждый из87 сценариев профиля выполняет10 посещений: четыре истории × cached absent/0/3 × class-source0/1, clean0 для каждой истории, плюс service-gate0 control; по29 сценариев для каждого recipe variant. Модель проверяет app counter/FD52, history/scan, аргументы/число вызовов, live word, cache наличие/класс/счётчики и report selection/bytes. Это не новая независимая модель всех38 байтов cache: компоненты cache дополнительно опираются на предыдущий собственный native proof в `797_dk2_cache`.

Начальные/конечные SHA Program совпали. Emulator ROM намеренно содержит recipe/input overlays: неизменность файла/Program не означает неизменность Emulator memory. Guard сравнивает ROM-like `0..D0000`, кроме user stack `9F80..A080` и моделируемых SFR/ESFR `FD00..FFFF`; FD52 и FD64 проверяются отдельно. r0 восстанавливается вA000; реальные DPP reads моделируются. Не утверждается неизменность всех прочих SFR или реальный startup/DPP/scheduler контекст.

## Четыре других собственных caller: статическая граница

Полные собственные тела в `*_local.json`: 1835 byte-checked CFG instructions, без native исполнения этих четырёх функций в данном раунде.

| class index | EQ16 тело / CALL | HR91 тело / CALL | Собственные raw gates |
|---|---|---|---|
|31|2F80E..2FC24 /2FC1A|312BA..316D0 /316C6|option87F0.4/8820.4; SFR FD10.8/FD12.2 выбирает ветвь|
|19|33E86..341A6 /34190|345DE..348FE /348E8|F8A0<B0A24 и F40F8>B0A2B / F80E<B0A7C и F4114>B0A83; option87F0.8/8820.8|
|15|A0980..A0CE6 /A0CCE|A0430..A07A0 /A077E|option87F0.7/8820.7, собственные lookups/state; то же тело отдельно обрабатывает17|
|16|A753E..A764C /A7576,A75BC|A70D8..A71E6 /A7110,A7156|option87F2.7/8822.7; live.bit1, readiness9180/91B2 и counter917E/91B0; то же тело отдельно обрабатывает18|

В этих телах прямое чтение FD52/own window flag не установлено. Это **не опровержение косвенной связи** через helpers/upstream. Из18 app bytes напрямую данной app-цепочкой потребляются2 (counter и thermal threshold);16 window bytes принадлежат отдельному ранее измеренному consumer. Непрерывная связь window/FD52 со всеми четырьмя DK2 callers остаётся неизвестной.

## Интерпретация и воспроизводимость

Измерено: raw index33, class3, words0480 и native serialized buffer. В [официальном справочнике Bosch OBD1000](https://www.boschdiagnostics.com/sites/default/files/documents/OBD1000%2520MNL%2520Rev%2520A%2520Bilingual-Codes.pdf) стандартный P0480 относится к цепи управления вентилятором1. Это возможная стандартная интерпретация, а не доказательство физического назначения firmware raw0480, DTC transport или связи с четырьмя DK2 классами. Физическое отключение DK2 не заявляется.

`manifest.json` фиксирует SHA финальных runner/Java, исходных профилей, evidence и зависимостей. `*_native.json` — финальный guarded PASS; `*_closure.json` — собственный dispatcher closure, необходимый runner; `*_local.json` — финальные статические четыре caller. Ошибочный prototype guard удалён: он ошибочно считал моделируемый FD52 immutable ROM, а не обнаруживал аномалию firmware. Образы и shared product/source/docs не изменялись.
