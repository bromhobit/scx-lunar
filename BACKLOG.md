# Backlog `scx_claw`

Задачи упорядочены по зависимостям; каждая может выполняться отдельно после закрытия своих входных критериев. Критерии ниже описывают требуемые проверки разработки, а не уже полученные результаты.

## Аудит фактического состояния на 2026-10-31

Этот статус не закрывает критерии ниже: он связывает реализацию и наблюдения с недостающими доказательствами. Подробные команды, live-снимки Xess, хеши и результаты сборок находятся в `SCX_LUNAR_v0.8_RESULTS.md`.

| ID | Статус | Что подтверждено и что ещё требуется |
|---|---|---|
| B0.1 | API/build/verifier подтверждены; runtime открыт | Xess verifier в 21:04 EET принял точный ABI-11 strict-кандидат `9fd23643…`; проверенный объект не установлен и не attached, активный PID не изменился. API-матрица и BTF compile есть; callback runtime остаётся отдельным gate. |
| B0.2 | Частично | ABI v10 имеет C/Rust размеры, offsets и marker-тесты; round-trip сериализация всех конфигурационных структур не подтверждена. |
| B0.3 | Подтверждено локальными тестами | Профиль guard/read-only CLI и отрицательные топологические случаи покрыты unit-тестами; это не доказывает ошибкоустойчивость на другом устройстве. |
| B1.1 | Частично | Установленный v0.8 verifier/load acceptance и длительное обычное выполнение наблюдались; повторяемые attach/detach и watchdog/fallback smoke-сценарии отдельно не выполнены. |
| B1.2 | Частично подтверждено на Xess | ABI-11 attach/SIGTERM/detach smoke в 20:59 EET наблюдал kernel sched_ext=disabled и восстановил исходный сервис; SIGKILL, watchdog и аварийный rescue ещё не упражнялись. |
| B1.3 | Частично | Affinity-aware routing и fail-closed hotplug реализованы, portable модели тестируются. Реальные hotplug/mask-race/liveness тесты Xess отсутствуют. |
| B1.4 | Не подтверждено | Есть vtime, ротация классов и ожидание-телеметрия; доказанных starvation bounds под конкурентной нагрузкой нет. |
| B2.1 | Частично | Steam scope обнаруживается и периодически сверяется, включая вложенные cgroup и lifecycle fixtures; inotify/event-driven monitor отсутствует. |
| B2.2 | Частично | Используются TID/starttime/TGID повторные проверки и generation/TTL; стресс повторного использования TID и перемещений cgroup на живой игре не выполнен. |
| B2.3 | Не подтверждено | Есть TTL, cleanup и обработка ошибок map updates; требуемая атомарная публикация/heartbeat и потеря control plane не доказаны стрессом. |
| B2.4 | Частично | Read-only dry-run оценивает Steam GAME affinity и режим; классы non-game, RT/system safety и полная таблица CPU/DSQ решений не моделируются. В текущей v0.8 сессии WoT наблюдались 586 TID, все с affinity 4–7; сохранённая v0.6 live-сессия имела 0–7 у 581/589 TID и CPU 0 у остальных 8. |
| B2.5 | Реализовано в кандидате; target runtime заблокирован текущим cpuset | ABI-11 strict использует P cluster/exact-P, отказывает при отсутствии P и запрашивает exit при невозможной affinity после attach. `select_cpu` также отказывается выдавать E CPU как подсказку для strict GAME без P. Точный объект прошёл Xess verifier. Синтетическая попытка target routing была безопасно отклонена preflight: `user.slice`/`system.slice` и `user@1000.service` имеют effective CPUs `4-7`, поэтому Steam child scope не может назначить P affinity. Текущий статус Intel LPMD `AUTO` известен, но его фактическое влияние на cpuset не подтверждено; для строгого target-теста нужно безопасно добиться P-доступности и восстановить исходное состояние; exact-P fairness/liveness остаются открытыми. Текущая установленная версия Gaming v0.8 не менялась. |
| B2.6 | Частично | Основная saturation/backlog развилка и telemetry есть; требуемые задержанный admission, spill/reversal hysteresis и сравнительные измерения не реализованы/не проверены. |
| B2.7 | Не подтверждено | Только чтение online CPU предусмотрено; включение/выключение E CPU при активной системе не тестировалось. |
| B3.1 | Частично | Есть MangoHud CSV parsing/join tooling; надёжность источника, полнота данных и capture overhead в реальном Xess прогоне не измерены. |
| B3.2 | Не реализовано | Frame-time adaptation отсутствует. |
| B3.3 | Не реализовано | Настраиваемые non-Steam overrides отсутствуют. |
| B3.4 | Частично | Профиль, counters, route histograms и exit messages доступны; полный статус map generation/class population/exit-reason workflow не доказан на runtime. |
| B4.1 | Частично | Сборщик и parsing tests существуют; повторяемость сцены, системные метаданные и overhead harness не валидированы. |
| B4.2 | Не выполнено | Нет требуемой baseline/strict матрицы с повторами по WoT и CPU-bound игре, питанию и доступным профилям мощности. |
| B4.3 | Не выполнено | Нет отдельного balanced A/B результата. |
| B4.4 | Предварительный NO-GO | По имеющимся данным выпуск и включение по умолчанию не одобряются: strict correctness и frame-pacing/energy benefit не подтверждены. Это защитный go/no-go по недостающим доказательствам, не вывод о проигрыше производительности. |
| B5.1 | Частично | Явный attach/SIGTERM stop и промежуточный kernel fallback подтверждены smoke-тестом ABI 11; исходный Gaming сервис восстановлен. Suspend/resume и daemon crash ещё не проверены; установленный сервис остаётся enabled. |
| B5.2 | Частично | README и сохранённый v0.6 rollback есть; 31.10.2026 v0.6 восстановлен на Xess с проверкой активного PID/ExecStart, sched_ext ops и rescue timer. Фактический forced-rescue/failure-path тест и отдельная проверка загрузки после reboot не выполнялись. |

Ключевой live-риск сейчас — в наблюдённой v0.8 сессии WoT имеет mask `4-7`, тогда как P CPU — `0-3`: текущая загрузка 1.2-секундной выборки была 92–94% на E и 1.7–32.5% на P. В v0.6 аналогичная сохранённая сессия допускала P CPUs; причина различия не установлена. Не следует приписывать его игре или scheduler без проверки и не следует подменять им A/B результат.

## P0 — база и API

### B0.1 — Зафиксировать API matrix целевого ядра

**Объём:** прочитать kernel BTF, sched_ext headers и libbpf доступность; перечислить struct_ops callbacks, DSQ helpers, cpumask и task/cgroup идентификацию. Сверить callbacks с `reference/p2dq-main.bpf.c` и `reference/p2dq-types.h`.

**Результат:** таблица capabilities/версий, выбранный build toolchain, документированный fallback. Ни один API не считается доступным по имени из reference без проверки target kernel.

**Готово, когда:** build smoke object проходит verifier на выделенном тестовом стенде либо capability помечена как блокирующая; неизвестная сигнатура не замаскирована.

### B0.2 — Описать BPF/Rust ABI

**Объём:** структуры `active_config`, `cpu_profile`, scope/task policy, stats; enum QoS, режимы; ABI version, generation и правила выравнивания.

**Готово, когда:** C и Rust compile-time размеры/alignment согласованы; тест roundtrip сериализации; неизвестный ABI отвергается.

### B0.3 — Профиль hardware guard и read-only CLI

**Объём:** парсер CPU list; DMI exact match; профиль P0–3/E4–7; online/cpuset/allowed пересечения; вывод sched_ext availability.

**Готово, когда:** unit cases покрывают неожиданный DMI, отсутствующий CPU, неполную online маску, неверный диапазон и пустую эффективную маску; CLI ничего не меняет.

## P1 — минимальный планировщик и безопасность

### B1.1 — Нейтральный `struct_ops` skeleton

**Объём:** минимальный набор callbacks, task state default, general DSQ, exit info, базовая статистика.

**Готово, когда:** verifier принимает объект на поддерживаемом стенде; повторяемые attach/detach smoke сценарии, watchdog/fallback проверены отдельно; production auto-start отсутствует.

### B1.2 — Проверить sched_ext lifecycle/fallback

**Объём:** исследовать текущую версию ядра и поведение watchdog при отказе BPF/loader и завершении daemon; написать runbook.

**Готово, когда:** аварийные сценарии проверены в тестовой среде и возврат к kernel scheduler задокументирован с наблюдаемыми признаками.

### B1.3 — Динамические CPU masks и affinity invariants

**Объём:** CPU class maps, online update, `select_cpu`, affinity-aware enqueue/dispatch, `set_cpumask`, hotplug handling.

**Готово, когда:** тесты доказывают `selected_cpu ∈ online ∩ scheduler_allowed ∩ task_allowed`; пустой preferred set, изменившаяся affinity и offline CPU не создают livelock/ошибочный dispatch.

### B1.4 — DSQ fairness и starvation counters

**Объём:** FIFO/virtual-time прототип, ограниченные slice, возраст ожидания, ограничение непрерывного игрового обслуживания, per-class wait stats.

**Готово, когда:** синтетическая конкурентная нагрузка не нарушает объявленные starvation bounds; методика и thresholds записаны.

## P2 — control plane и QoS

### B2.1 — cgroup v2 Steam monitor

**Объём:** обнаружение app.slice; regex из baseline prototype; lifecycle events + reconciliation; вложенные Proton cgroup; scope исчезновение.

**Готово, когда:** fixture-тесты cover create/delete, вложенность, переименование/неожиданный путь и пропущенное событие; monitor только читает cgroupfs.

### B2.2 — Выбрать безопасную task/cgroup identity схему

**Объём:** доказать через target API один путь: task cgroup ID в struct_ops либо task registry с generation/starttime и безопасной BPF корреляцией.

**Готово, когда:** повторное использование TID не наследует `game`; старые scope/map entries не применяются после generation change; при невозможности — routing не активируется.

### B2.3 — Versioned map writer и heartbeat

**Объём:** двойной буфер/подходящая атомарная публикация, stale cleanup, heartbeat, map error handling.

**Готово, когда:** стресс-тест обновлений параллельно enqueue не видит torn profile; потеря daemon приводит к документированному neutral exit/fallback.

### B2.4 — Ввести QoS-классы с dry-run

**Объём:** `game`, `interactive`, `utility`, `background`, `critical`, `unclassified`; показать предполагаемые CPU/DSQ решения без attach.

**Готово, когда:** scope и synthetic task fixtures классифицируются как ожидается; неизвестные задачи остаются нейтральными; система/RT не попадают в E по широкому правилу.

### B2.5 — `gaming-strict` маршрутизация

**Объём:** Steam game только на P, game DSQ, насыщение P = ожидание P; никаких E spill.

**Готово, когда:** dispatch trace при синтетической P saturation содержит 0 game dispatch на E и ни одного CPU вне affinity; прочие runnable классы удовлетворяют starvation criteria.

### B2.6 — `balanced` spill эксперимент

**Объём:** отдельный режим с порогом ожидания, ограниченным E spill и телеметрией; strict остаётся default.

**Готово, когда:** spill admission/reversal hysteresis тестируется, каждое решение наблюдаемо; измерения показывают tradeoff отдельно. Не включать автоматически.

### B2.7 — Claw Power Studio coexistence

**Объём:** только read-only наблюдение online E CPU, реакции на пустую E маску; никаких записей в его config/API.

**Готово, когда:** включение/выключение E по внешнему сценарию безопасно обновляет маски; нет попыток включать CPU или конкурировать за управление.

## P3 — интерактивные сигналы и полировка

### B3.1 — Frame-time telemetry feasibility

**Объём:** оценить MangoHud/Steam feed, полноту timestamp, пропуски, связь с game scope; вне BPF оценить capture overhead.

**Готово, когда:** источник и точность описаны; если надёжность не подтверждена, feature остаётся выключенной.

### B3.2 — Ограниченная frame-time adaptation

**Объём:** hysteresis, smoothing, rate limit и безопасные пределы изменения class weight/admission. Не менять strict game P-only правило.

**Готово, когда:** replay тест шумных/пропущенных данных не вызывает oscillation; baseline без сигнала идентичен фиксированной политике.

### B3.3 — Non-Steam overrides

**Объём:** opt-in config по app ID/cgroup/process group с приоритетом и проверкой идентичности.

**Готово, когда:** ошибочная/устаревшая запись не классифицирует произвольный процесс как game; конфликт правил детерминирован.

### B3.4 — Диагностика и статус CLI

**Объём:** профиль, maps generation, классы/численность, DSQ stats, spills, affinity reject, exit reason.

**Готово, когда:** сообщение об отказе attach и класс-маршрутизация понятны без разбора BPF printk; сбор диагностики read-only.

## P4 — измерения и решение о выпуске

### B4.1 — Стабилизировать benchmark harness

**Объём:** фиксированная сцена/replay; захват frame time, power, температур, runtime CPU, scheduler wait и миграций; метаданные и отбраковка.

**Готово, когда:** один и тот же baseline повторяется; захват не создаёт заметного scheduler overhead; скрипт не меняет TDP, E-core или системный scheduler.

### B4.2 — A/B матрица baseline/strict

**Объём:** WoT Steam ID 1407200 + CPU-bound игра; 15/25/35 W только доступные профили; AC/battery; ≥5 повторов на ячейку, ≥10 минут записи после прогрева.

**Готово, когда:** опубликованы сырые результаты, средние/разброс и все исключённые прогоны; условия между сравниваемыми вариантами сопоставимы.

### B4.3 — Отдельное сравнение balanced

**Объём:** те же метрики при optional E spill, отдельный анализ P/E runtime и frame-time tradeoff.

**Готово, когда:** strict и balanced не объединены в один результат; spill rate указан.

### B4.4 — Применить критерии go/no-go

**Объём:** сверить метрики с порогами в `PLAN.md`; оформить вывод «подтверждено», «не подтверждено» или «неопределённо».

**Готово, когда:** не заявлено улучшение без воспроизводимого результата; регрессия/неопределённость блокирует рекомендацию включать планировщик по умолчанию.

## P5 — эксплуатация после подтверждения

### B5.1 — Ручные команды запуска/остановки

**Объём:** session-scoped attach/detach, проверки до запуска, отказ при hardware mismatch, обязательный status и cleanup.

**Готово, когда:** suspend/resume, daemon crash и explicit stop проверены в тестовой среде; system fallback подтверждён.

### B5.2 — Документация пользователя и rollback

**Объём:** краткое описание режимов, ограничений, журнала ошибок и возврата к kernel fallback.

**Готово, когда:** пользователь может проверить профиль, запустить тест вручную и восстановить штатное состояние; автоматическое включение требует отдельного доказательства стабильности и решения проекта.
