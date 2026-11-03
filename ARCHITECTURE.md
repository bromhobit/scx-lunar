# Архитектура `scx_claw`

## Обзор

`scx_claw` состоит из BPF scheduler, Rust control plane и read-only CLI/telemetry. BPF отвечает за решения на горячем пути: куда поставить runnable задачу, какой DSQ обслужить и какой допустимый CPU выбрать. Rust определяет профиль устройства, наблюдает lifecycle cgroup v2, обновляет карты и агрегирует диагностику. Классификация не изменяет task affinity и не переписывает системные cgroup.

```mermaid
flowchart LR
  HW[sysfs DMI topology online CPU] --> CP[clawd профиль и маски]
  CG[cgroup v2 Steam scopes Proton children] --> CP
  CP -->|versioned BPF maps| BPF[sched_ext struct_ops BPF]
  TASK[runnable task и kernel affinity cpuset] --> BPF
  BPF --> DSQ[QoS DSQ по классу CPU]
  DSQ --> CPU[P0-3 / E4-7 допустимые CPU]
  BPF --> ST[per-CPU статистика и exit reason]
  ST --> CP
  CP --> CLI[clawctl status и логи]
```

## Компоненты и обязанности

### BPF scheduler

- Реализует struct_ops callbacks, подтверждённые для целевого ядра.
- Получает компактный CPU профиль, режим, generation, class rules и task metadata.
- Выбирает CPU/DSQ только внутри пересечения топологических и kernel-enforced масок.
- Выполняет QoS dispatch и starvation safeguards; не занимается обходом дерева cgroup, чтением файлов или frame-time парсингом.
- Хранит малое per-task состояние: класс, флаги, ожидание/виртуальное время, версию записи. Default класс — `unclassified`.
- Публикует per-CPU счётчики и scheduler exit reason.

### Rust `clawd`

- `profile`: DMI и topology validation; `cpu_capacity`/частоты не считать доказательством P/E.
- `cpus`: читает online и доступные cpuset/allowed ограничения; формирует class masks; наблюдает hotplug.
- `cgroup`: следит за Steam scope и дочерними cgroup, сопоставляет task lifecycle с QoS; неопределённые задачи не получают повышенный класс.
- `maps`: владеет map ABI и версионированием; транзакционно публикует конфигурацию; удаляет stale task/scope записи.
- `telemetry`: агрегирует stats, heartbeat, BPF exit info; не выполняет скрытых изменений системы.
- `lifecycle`: первая версия предлагает dry-run и ручной foreground запуск. Автозагрузка/постоянный service — вне начального scope.

### `clawctl`

- `check`: только чтение и отчёт о совместимости.
- `status`: профиль, маски, generation, scopes, количество задач по классу, ошибки и статистика.
- `run --dry-run`: показывает классификацию и план маршрутизации без attach.
- Будущие `start/stop` должны быть явными и иметь привязанный к сессии cleanup; команда не должна редактировать systemd, loader или настройки TDP.

## CPU-модель

Профиль для MSI Claw 8 AI+ A2VM задаёт P `{0,1,2,3}` и E `{4,5,6,7}`. После аппаратной валидации эффективные маски вычисляются динамически:

```text
P_effective = P_configured ∩ cpu_online ∩ scheduler_allowed
E_effective = E_configured ∩ cpu_online ∩ scheduler_allowed
task_eligible = (P_effective ∪ E_effective) ∩ task_allowed
```

Для предпочтения класса пересечь отдельно `P_effective ∩ task_allowed` или `E_effective ∩ task_allowed`. Сама affinity/cpuset маска задачи имеет последнее слово. Если классовая preferred маска пуста, применить политику fallback; не синтезировать CPU.

Если устройство не совпадает с поддержанным DMI, топология не соответствует ожидаемой карте, online CPU неожиданны или CPU index вне диапазона — отказ attach. При runtime hotplug поколение масок увеличивается; stale generation не используется. Если конкретный sched_ext callback для обновления CPU lifecycle недоступен, daemon должен безопасно остановить эксперимент и использовать kernel fallback.

## Классификация и поток данных

1. `clawd` читает cgroup v2 и распознаёт `app-steam-app<ID>-<PID>.scope` в пользовательском `app.slice`.
2. События файловой системы дают быстрый lifecycle; периодическая reconciliation находит пропущенные события.
3. Дочерние cgroup рассматриваются частью игры. Членство проверяется по cgroup hierarchy/`cgroup.threads` и сверяется с task identity. Идентичность ограничена жизнью задачи; PID/TID reuse требует generation/starttime проверки.
4. Control plane записывает scope/cgroup policy либо task records в BPF map. BPF применяет класс при callback.
5. Удаление scope, task exit или несоответствие generation обнуляет/нейтрализует запись. Map miss всегда означает `unclassified`.

### Выбор представления cgroup в BPF

До реализации нужно проверить kernel API. При наличии корректно доступного cgroup ID для задачи в struct_ops, передавать cgroup ID + policy generation и хранить ограниченный набор активных game scope. Если такого пути нет, использовать userspace task registry (`tid`, generation/starttime, class, expiry) и сопоставить его с задачей в BPF через поддерживаемый идентификатор. Нельзя полагаться на чтение текущего процесса через helper, если callback обрабатывает другой `task_struct`; нельзя использовать PID без защиты от повторного использования. Если ни один вариант не может быть реализован безопасно на целевом ядре, Steam routing блокируется до решения, а scheduler остаётся нейтральным.

## DSQ и маршрутизация

Минимальные глобальные DSQ: `DSQ_GAME_P`, `DSQ_INTERACTIVE_P`, `DSQ_UTILITY_E`, `DSQ_BACKGROUND_E`, `DSQ_GENERAL`. Динамически созданные DSQ IDs фиксировать в ABI/config; не кодировать ID ad hoc в userspace.

| QoS | Путь enqueue | CPU dispatch |
|---|---|---|
| game / strict | `DSQ_GAME_P` | только P, после проверки task affinity; при насыщении ожидание на P |
| game / balanced | `DSQ_GAME_P`, затем E spill только после admission threshold и записи telemetry | P сначала; E допускается лишь после режима spill и проверки affinity |
| interactive | `DSQ_INTERACTIVE_P` | P сначала, потом разрешённый fallback с конечным ожиданием |
| utility | `DSQ_UTILITY_E` | E сначала, P overflow после aging/насыщения |
| background | `DSQ_BACKGROUND_E` | E first; P overflow только при starvation bound и разрешённой маске |
| unclassified/critical | `DSQ_GENERAL` | допустимый CPU с минимальным изменением поведения; RT/deadline оставить ядру |

DSQ не является CPU affinity. Любая task может оказаться в очереди, которую текущий CPU обслуживать не вправе; поэтому `dispatch` проверяет принадлежность CPU классу и актуальный `task_allowed`. Work stealing не пересекает классовую границу, кроме явно разрешённого overflow. При affinity change после enqueue задача остаётся недиспетченной на неподходящем CPU и перемещается/ожидает корректной очереди без livelock.

Сначала использовать FIFO с ограниченным slice или поддерживаемый DSQ virtual-time механизм; выбрать одно после минимального прототипа и проверки API. Не переносить в первую версию сложные очереди/arena P2DQ. QoS влияет на относительное обслуживание, но starvation age и квоты ограничивают монополию.

## Контракт BPF maps

ABI определить в `bpf/claw_types.h` и повторить в Rust с проверкой размера/alignment на сборке. Все записи содержат `abi_version` или находятся под конфигурацией с ABI-версией.

| Map (предлагаемое имя) | Ключ | Значение | Владелец/правила |
|---|---|---|---|
| `active_config` | singleton 0 | ABI version, active generation, mode, profile ID, enabled flags, thresholds | control plane пишет целиком только после подготовки зависимостей; BPF читает snapshot и отвергает неизвестную версию |
| `cpu_profile` | CPU ID (0–7) | core class, online/allowed flags, generation | daemon обновляет при topology/hotplug; фактическая task affinity всё равно kernel-owned |
| `scope_policy` | cgroup ID или подтверждённая cgroup key | QoS class, generation, active flag | Rust lifecycle monitor; cgroup API доступность — M0 gate |
| `task_policy` (fallback) | TID + task generation | QoS class, scope generation, expiry | использовать только при безопасном BPF сопоставлении generation; map miss/expiry = `unclassified` |
| `task_storage` (если поддержан) | kernel task object | class cache, last generation, wait/runtime counters | lifetime управляет kernel storage; BPF освобождает/инициализирует в callbacks; Rust не хранит pointer |
| `stats` | per-CPU index | enqueue/dispatch по классу, spill, affinity rejection, wait buckets, errors | BPF пишет per-CPU; userspace периодически читает и агрегирует |
| `control_heartbeat` | singleton 0 | monotonic timestamp/counter | daemon heartbeat; BPF использует только если helper/time source и timeout реализуемы безопасно; иначе loader сам завершает attach |

### Публикация config без torn state

1. Написать новый слот конфигурации с `generation = current + 1`, включая CPU profile и scope policy.
2. Проверить все записи и успешность update.
3. Атомарно обновить `active_config` указателем на слот/generation.
4. BPF читает generation из одного snapshot и принимает только map записи с тем же generation. Запись не совпала — `unclassified`/нейтральный fallback.
5. После grace period удалить предыдущие правила. Определить фактическую синхронизацию по типу BPF map и допустимым API, а не полагаться на общую транзакцию между maps.

Если слотирование не подходит используемым map types, применить RCU-совместимую map-in-map/двойной буфер после проверки kernel support. Частичные обновления не должны приводить к выбору неизвестного CPU.

## BPF callback contract

- `init`: проверить профайл, ABI и masks; создать DSQ; ошибиться до attach при недопустимом состоянии.
- `init_task`: установить `unclassified`, нулевые счётчики и generation sentinel.
- `select_cpu`: вернуть только разрешённый idle CPU из preferred eligible set; при неудаче сохранить допустимый previous CPU или использовать контрактный sentinel для обычного enqueue.
- `enqueue`: выбрать класс и DSQ; проверить strict class policy; direct-local dispatch только если текущий CPU подходит по affinity и классу. При enqueue flags соблюдать значение/ограничения target API.
- `dispatch`: обслуживать DSQ, разрешённый классу текущего CPU; повторно проверить affinity. Возврат из callback без успешного move допустим только если API гарантирует последующий dispatch/kick; это проверить в целевой версии.
- `running`/`stopping`: время выполнения, vtime/weight, aging и статистика.
- `set_cpumask`: отметить/обновить состояние и kick при необходимости; не кэшировать старую affinity как истину.
- `exit_task`: освобождение storage/cleanup.
- `exit`: записать причину выхода и версии config.

В `reference/p2dq-main.bpf.c` реально используются одноимённые `BPF_STRUCT_OPS` callback wrappers, `SCX_OPS_DEFINE`, `scx_bpf_dsq_insert`, `scx_bpf_dsq_insert_vtime`, `scx_bpf_dsq_move_to_local`, `scx_bpf_get_idle_cpumask`, `scx_bpf_put_cpumask`, `scx_bpf_test_and_clear_cpu_idle`, `scx_bpf_kick_cpu`; это ориентир для сверки исходника. Конкретные сигнатуры, optional callbacks и семантику sentinel/flags подтвердить по установленным target headers до компиляции.

## Конкурентность, ошибки и пределы

- Горячие данные либо read-mostly, либо per-CPU. Не использовать map spinlock для сложной логики.
- Task state не содержит долгоживущих обычных kernel pointers. Cgroup/task object lifetime и RCU следуют правилам target BTF/libbpf.
- Если требуется lock, выделить правильный тип памяти и доказать доступ verifier; `arena_spin_lock` применим только к Arena-backed lock. В P2DQ baseline уже исправляли ошибочное использование arena lock на map memory.
- Ограничить BPF обход максимумом 8 CPU профиля; cgroup дерево обходит Rust userspace.
- Невалидная generation, map miss, неизвестный QoS, исчезнувшая affinity маска или offline target → не угадывать; использовать допустимый нейтральный путь либо аварийно завершить attach при нарушении инварианта.
- Watchdog `sched_ext` и kernel fallback — последняя страховка. Не считать их заменой тестированию stop/recovery.

## Версии и совместимость

Поддержка начинается только после обнаружения необходимого `sched_ext` на текущем ядре и успешной проверки struct_ops/helper/BTF набора. В `clawctl check` перечислять capability по факту; не делать вывод только по номеру версии ядра. API совместимости держать в одном слое адаптера, вместо условных вызовов по всему BPF коду. Для каждой поддерживаемой версии kernel/libbpf вести build/verifier matrix.

## Наблюдаемость

Показывать текущий режим, профиль и generation, онлайн/эффективные P/E маски, количество задач каждого класса, DSQ queue/wait данные, переходы game→CPU, game E spill, affinity rejection, watchdog/fallback и последние ошибки. Логи содержат монотонную метку времени и версию бинарей. Собирать frame-time/power метрики в benchmark harness, а не блокировать BPF hot path.
