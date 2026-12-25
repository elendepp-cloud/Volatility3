# Volatility 3 — Чит-шит

> [!NOTE]
> **Что это такое**
> Volatility 3 — открытый фреймворк Volatility Foundation для анализа дампов оперативной памяти (RAM). Понимает образы `.vmem`, `.raw`, `.mem`, `.dmp`, файлы гибернации и др. В отличие от Volatility 2 не требует профиля (`--profile`): версия ОС и ядра определяется автоматически по symbol tables. Все команды ниже проверены по актуальному коду репозитория `volatilityfoundation/volatility3`.

## Установка

```bash
git clone [https://github.com/volatilityfoundation/volatility3.git](https://github.com/volatilityfoundation/volatility3.git)
cd volatility3
python3 vol.py -h          # справка + проверка, что всё работает
```

## Базовый синтаксис

```bash
python3 vol.py -f <путь/к/дампу> <windows|linux>.<плагин> [опции]
```

> [!TIP]
> **Ускорение ввода**
> Чтобы не печатать путь к дампу в каждой команде, задай переменную:
> ```bash
> MEM=~/Desktop/Investigations/Investigation-1.vmem
> python3 vol.py -f $MEM windows.info
> ```

---

## 1. Информация о системе

| Плагин | Команда | Что даёт |
| :--- | :--- | :--- |
| `windows.info` | `python3 vol.py -f $MEM windows.info` | Версия и архитектура Windows, время загрузки, число ядер, путь до kernel |

```bash
python3 vol.py -f ~/Desktop/Investigations/Investigation-1.vmem windows.info
```

> [!WARNING]
> **Про `linux.info`**
> Плагин `linux.info`, упоминаемый в старых уроках, в актуальной ветке Volatility 3 отсутствует. Версию ядра Linux смотри плагином `banners.Banners` (top-level), остальные данные — через отдельные linux-плагины (см. раздел [13. Linux-дампы](#13-linux-дампы)).

---

## 2. Перечисление процессов

### Активные процессы — `pslist`

```bash
python3 vol.py -f $MEM windows.pslist
```

Базовый способ: обходит двусвязный список объектов `EPROCESS` в памяти ядра. Показывает PID, PPID, время создания/выхода, потоки. Не видит процессы, скрытые через DKOM (вырезание из списка).

### Иерархия процессов — `pstree`

```bash
python3 vol.py -f $MEM windows.pstree
```

То же, но в виде дерева «родитель → потомки». Полезно для поиска аномалий: системный процесс с чужим родителем, `cmd.exe` под `notepad.exe` и т.п.

### Скрытые и завершённые процессы — `psscan`

```bash
python3 vol.py -f $MEM windows.psscan
```

Сканирует сырую память в поисках структур `EPROCESS`, а не идёт по спискам. Находит:
- процессы, скрытые руткитом (DKOM-evasion);
- завершённые процессы, чьи структуры ещё лежат в памяти (часто это и есть след малвари).

> [!TIP]
> **Кросс-сравнение**
> Если процесс есть в `psscan`, но отсутствует в `pslist`/`pstree` — он скрыт. Есть готовый плагин-агрегатор `windows.psxview`, который сопоставляет результаты сразу из нескольких источников (`pslist`, `psscan`, `thrdscan` и др.) и помечает процессы флагом `False`.

### Дополнительно

| Плагин | Команда | Что даёт |
| :--- | :--- | :--- |
| `cmdline` | `python3 vol.py -f $MEM windows.cmdline` | Полные командные строки процессов — чем и как запускались |
| `hollowprocesses` | `python3 vol.py -f $MEM windows.hollowprocesses` | Поиск process hollowing (подмена исполняемого кода процесса) |
| `ldrmodules` | `python3 vol.py -f $MEM windows.ldrmodules --pid <PID>` | DLL, вырезанные из списков загрузчика (скрытые DLL) |
| `thrdscan` | `python3 vol.py -f $MEM windows.thrdscan` | Сканирование потоков, скрытых от `pslist` |

---

## 3. Хэндлы — файлы, реестр, потоки

```bash
python3 vol.py -f $MEM windows.handles
python3 vol.py -f $MEM windows.handles --pid 1234    # только один процесс
```

Показывает таблицу хэндлов процесса: открытые файлы, ключи реестра, мьютексы, события, потоки. Полезно, чтобы понять, к каким ресурсам процесс обращался: конфиги, автозагрузка, named pipes.

---

## 4. Сеть

### Активные соединения — `netstat`

```bash
python3 vol.py -f $MEM windows.netstat
```

Соединения из таблиц TCP/UDP ядра: локальный/удалённый адрес и порт, состояние, PID-владелец.

### Скрытые сокеты — `netscan`

```bash
python3 vol.py -f $MEM windows.netscan
```

Сканирует память на структуры сокетов — находит и закрытые/удалённые соединения, которых нет в таблицах. Основной инструмент для поиска C2-каналов малвари.

---

## 5. DLL и исполняемые образы

```bash
python3 vol.py -f $MEM windows.dlllist                          # все процессы
python3 vol.py -f $MEM windows.dlllist --pid 1234               # один процесс
python3 vol.py -f $MEM windows.dlllist --pid 1234 --dump        # + выгрузить PE на диск
```

Список загруженных DLL процесса с базовым адресом и путём на диске. Аномалия — DLL с «кривым» путём (temp, AppData) или DLL, которой нет в `ldrmodules`.

> [!TIP]
> **Смежные плагины**
> - `windows.ldrmodules` — сравнивает списки PEB и VAD: находит unlinked (скрытые) DLL.
> - `windows.iat` — таблицы импорта, поиск хуков IAT.
> - `windows.pe_symbols` — резолвит символы PE из дампа.

---

## 6. Поиск внедрённого кода (Malware Analysis)

### `malfind` — главный детектор инъекций

```bash
python3 vol.py -f ~/Desktop/Investigations/Investigation-1.vmem windows.malfind
python3 vol.py -f $MEM windows.malfind --pid 1234 --dump       # выгрузить найденное
```

Ищет в адресных пространствах процессов регионы памяти с правами `PAGE_EXECUTE_READWRITE` (RWX) и нестандартным содержимым — классический признак code injection / шеллкода. Выводит hex-дамп и дизассемблер начала региона.

### `vadinfo` — детали виртуальной памяти

```bash
python3 vol.py -f $MEM windows.vadinfo
python3 vol.py -f $MEM windows.vadinfo --pid 1234              # VAD одного процесса
```

Подробная информация о дескрипторах виртуальной памяти (Virtual Address Descriptors): диапазоны, защиты, тип (private/mapped), теги. Нужен при ручном разборе подозрительных регионов и heap-аллокаций, которые нашёл `malfind`.

> [!IMPORTANT]
> **Связка для ручного анализа**
> 1. `malfind` → нашёл RWX-регион в процессе X.
> 2. `vadinfo --pid X` → границы и тип региона.
> 3. `memmap --pid X --dump` → выгрузил память процесса в файл.
> 4. Статический анализ дампа в Ghidra / IDA / strings.

---

## 7. SSDT Hook Detection

```bash
python3 vol.py -f ~/Desktop/Investigations/Investigation-1.vmem windows.ssdt
```

Windows использует System Service Descriptor Table (SSDT) для резолва адресов системных вызовов. Руткиты перезаписывают SSDT-записи, перенаправляя легитимные вызовы (например, `NtCreateFile`) на свои функции. Плагин выводит таблицу и указывает, если обработчик указывает вне модуля ядра (`ntoskrnl.exe`, `win32k.sys` и т.д.).

> [!WARNING]
> **Когда запускать**
> Рекомендация урока: SSDT-инспекцию выполнять после обнаружения подозрительных kernel-модулей или аномального поведения процессов — иначе выхлоп будет слишком шумным.

Смежные проверки ядра: `windows.unhooked_system_calls`, `windows.direct_system_calls`, `windows.indirect_system_calls` (свежие плагины против direct/indirect syscall-техник).

---

## 8. Kernel-модули и драйверы

### Загруженные модули — `modules`

```bash
python3 vol.py -f $MEM windows.modules
```

Драйверы и kernel-модули, загруженные в память, из списка ядра. Каждая запись: базовый адрес, размер, имя и путь файла.

### Скрытые драйверы — `driverscan`

```bash
python3 vol.py -f $MEM windows.driverscan
```

`modules` идёт по связанным спискам и может пропустить скрытые драйверы. `driverscan` сканирует сырую память на структуры `DRIVER_OBJECT`, в т.ч. unlinked (вырезанные из списков).

### Модули без списков — `modscan`

```bash
python3 vol.py -f $MEM windows.modscan
```

Сканирует память на `MODULE_OBJECT`-структуры независимо от связанных списков — вскрывает стелс-драйверы, которые не видны ни в `modules`, ни в `driverscan`. Плюс умеет дампить (см. [9. Дампы артефактов](#9-дампы-артефактов)).

### Callbacks — `callbacks`

```bash
python3 vol.py -f $MEM windows.callbacks
```

Малварь регистрирует колбэки на создание процесса, загрузку образа, создание потока. Плагин выводит зарегистрированные колбэки и их адреса — смотри на функции из неизвестных/нестандартных модулей (адрес вне известных драйверов = подозрительно).

### IRP-таблицы — `driverirp`

```bash
python3 vol.py -f $MEM windows.driverirp
```

Разбирает IRP (I/O Request Packet) dispatch-таблицы драйверов. Подозрительные признаки: драйвер вообще не регистрирует IRP-функции или они указывают в память, не принадлежащую драйверу.

> [!TIP]
> **Сравни списки**
> Драйвер есть в `modscan`/`driverscan`, но отсутствует в `modules` → он скрыт от стандартных списков. Это главная связка для детекта руткитов уровня ядра.

---

## 9. Дампы артефактов

> [!WARNING]
> **Важно про `moddump` и `procdump`**
> В уроке упоминается `windows.moddump`, а в старых гайдах — `procdump`. Это имена Volatility 2: в Volatility 3 таких плагинов нет (проверено по коду). Эквиваленты:
> - дамп драйверов → `windows.modscan --dump` или `windows.modules --dump`;
> - дамп исполняемых файлов процессов → `windows.pslist --dump`.

| Что выгружаем | Команда |
| :--- | :--- |
| PE-файлы процессов | `python3 vol.py -f $MEM windows.pslist --dump --output-dir out/` |
| Найденные при скане процессы | `python3 vol.py -f $MEM windows.psscan --dump --output-dir out/` |
| Драйверы (замена `moddump`) | `python3 vol.py -f $MEM windows.modscan --dump --output-dir out/` |
| Вся память процесса | `python3 vol.py -f $MEM windows.memmap --pid 1234 --dump --output-dir out/` |
| Файлы из памяти | `python3 vol.py -f $MEM windows.dumpfiles --pid 1234 --dump` |
| Файл-объект по адресу | `python3 vol.py -f $MEM windows.dumpfiles --virtaddr 0x... --output-dir out/` |

Выгруженные модули/PE дальше отдаются на статический реверс в Ghidra или IDA, строки смотрят через `strings`.

Смежное: `windows.filescan` (скан всех файл-объектов), `windows.pedump` (выгрузка PE по базовому адресу), `windows.strings` (строки + указатель на физический адрес).

---

## 10. YARA-сканирование

```bash
# Свои правила файлом (скан памяти ядра)
python3 vol.py -f $MEM yarascan.YaraScan --yara-file rules.yar

# Простой поиск строки прямо из командной строки
python3 vol.py -f $MEM yarascan.YaraScan --yara-string "mimikatz"

# Только память конкретного процесса
python3 vol.py -f $MEM windows.vadyarascan.VadYaraScan --pid 1234 --yara-file rules.yar
```

Ищет в памяти строки, паттерны и составные правила по YARA-файлу или правилу, заданному в командной строке. В Volatility 3 сканер ядра — top-level плагин `yarascan.YaraScan` (не `windows.yarascan`), для пользовательских процессов — `windows.vadyarascan.VadYaraScan`.

---

## 11. Полезные флаги

### Глобальные (работают с любым плагином)

| Флаг | Назначение |
| :--- | :--- |
| `-f <file>` | Путь к дампу памяти (обязательный) |
| `-o, --output-dir <dir>` | Куда сохранять выгруженные файлы (`--dump`) |
| `-v` | Подробный вывод (повтор `-vv` — ещё подробнее) |
| `-q` | Тихий режим |
| `--filters <спец. формат>` | Фильтр строк вывода в формате `[+-]колонка,паттерн`, например `--filters PID,1234` |
| `-s, --symbol-dirs <dir>` | Дополнительные пакеты symbol tables |
| `--offline` | Не ходить в сеть за symbol tables |
| `-h` | Справка по `vol.py` или конкретному плагину |

### Флаги плагинов

| Флаг | Назначение |
| :--- | :--- |
| `--pid <PID>` | Ограничить работу одним/несколькими процессами |
| `--dump` | Выгрузить артефакты на диск |
| `--virtaddr, --physaddr` | Адрес виртуальный/физический (для `dumpfiles`, `vadinfo`) |
| `--yara-file, --yara-string` | Правила YARA файлом / строкой |
| `--major <N>` | Фильтр IRP major-функций (`driverirp`) |

---

## 12. Workflow расследования (порядок действий)

> [!IMPORTANT]
> **Пошаговый разбор свежего дампа `.vmem`**
> 1. **Идентификация системы** — `windows.info`: какая ОС, версия ядра, uptime.
> 2. **Процессы** — `windows.pslist` + `windows.pstree`: аномальные имена, пути, родительские связи, случайные PID.
> 3. **Скрытые процессы** — `windows.psscan` и `windows.psxview`: расхождения списков = evasion.
> 4. **Как запускались** — `windows.cmdline`: подозрительные аргументы, скрипты, пути из temp.
> 5. **Инъекции** — `windows.malfind` (+`--dump`): RWX-регионы, шеллкод.
> 6. **Сеть** — `windows.netstat`, затем `windows.netscan`: внешние соединения, C2, странные порты.
> 7. **Активность процессов** — `windows.handles`, `windows.dlllist`, `windows.ldrmodules`: файлы, реестр, скрытые DLL.
> 8. **Ядро** — `windows.modules` → `windows.driverscan` + `windows.modscan` → `windows.callbacks` + `windows.driverirp`; SSDT (`windows.ssdt`) — после обнаружения подозрительных модулей.
> 9. **Дампы для реверса** — `memmap --dump`, `dumpfiles`, `modscan --dump`; дальше Ghidra/IDA.
> 10. **Сигнатуры и таймлайн** — `yarascan.YaraScan` с правилами, `timeliner.Timeliner` — общая хронология событий.

---

## 13. Linux-дампы

| Плагин | Команда | Что даёт |
| :--- | :--- | :--- |
| `banners` | `python3 vol.py -f $MEM banners.Banners` | Версия ядра (banner) — вместо `linux.info` |
| `linux.pslist` | `python3 vol.py -f $MEM linux.pslist` | Процессы |
| `linux.bash` | `python3 vol.py -f $MEM linux.bash` | История bash из памяти |
| `linux.lsmod` / `linux.modxview` | `python3 vol.py -f $MEM linux.lsmod` | Загруженные модули / кросс-сравнение скрытых модулей |
| `linux.check_syscall` | `python3 vol.py -f $MEM linux.check_syscall` | Хуки syscall-таблицы (аналог SSDT) |
| `linux.check_afinfo` | `python3 vol.py -f $MEM linux.check_afinfo` | Подмена протокольных операций (скрытие сокетов) |
| `linux.malfind` | `python3 vol.py -f $MEM linux.malfind` | Внедрённый код |
| `linux.module_extract` | `python3 vol.py -f $MEM linux.module_extract -o out/` | Выгрузка kernel-модуля на диск |

---

## 14. Шпаргалка Volatility 2 → Volatility 3

| Volatility 2 | Volatility 3 |
| :--- | :--- |
| `--profile=Win7SP1x64` | не нужен, определяется автоматически |
| `vol.py -f dump pslist` | `python3 vol.py -f dump windows.pslist` |
| `procdump -p <PID>` | `windows.pslist --dump --pid <PID>` |
| `moddump` | `windows.modscan --dump` / `windows.modules --dump` |
| `yarascan -Y "строка"` | `yarascan.YaraScan --yara-string "строка"` |
| `--dump-dir=DIR` | `-o DIR` / `--output-dir DIR` |
| `linux.info` | `banners.Banners` + отдельные linux-плагины |
