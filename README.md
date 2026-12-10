# Лабораторная работа № 3. DLL-инъекции в C++ и противодействие им

## Цель работы

Изучить, как в Windows происходит загрузка DLL в процесс и как ограничить загрузку сторонних библиотек.

## Задание

1. Изучить исходный проект на C++ и определить назначение его компонентов.
2. Реализовать первый вариант защиты из методических материалов. Для этого настроить политику загрузки DLL при запуске целевого процесса с помощью `UpdateProcThreadAttribute`.
3. Сравнить поведение проекта без защиты и с включённой защитой. Зафиксировать, удалось ли загрузить тестовую DLL в каждом случае.
4. Сделать вывод о том, какие библиотеки блокирует выбранная политика.

## Теория

### Динамические библиотеки в Windows

DLL (Dynamic Link Library) — динамически подключаемая библиотека. Она содержит функции, которыми может пользоваться программа. Windows может загрузить библиотеку при запуске программы или уже во время её работы.

У каждого процесса есть своё виртуальное адресное пространство. В нём находятся код и данные, с которыми работает процесс. Когда Windows загружает DLL, она размещает библиотеку в том же адресном пространстве. Поэтому код библиотеки выполняется внутри процесса и может обращаться к его данным.

### DLL-инъекция

DLL-инъекция — внедрение динамической библиотеки в другой работающий процесс. Процесс, в который загружается библиотека, называется целевым. В методичке этот механизм рассматривается на примере программы на C++ с использованием Win32 API.

Риск связан с тем, что внедрённая библиотека выполняет свой код внутри целевого процесса. Если библиотека содержит вредоносный код, он может читать или изменять данные этого процесса.

### Первый вариант защиты

Первый вариант из методички основан на ограничении загрузки DLL по цифровой подписи. Программа, которая запускает целевой процесс, с помощью `UpdateProcThreadAttribute` задаёт атрибут `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`. В этом атрибуте указывается политика `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON`.

Затем `CreateProcess` запускает целевую программу с этой политикой. Windows применяет ограничение к новому процессу с момента его создания. При загрузке DLL система проверяет её цифровую подпись и блокирует библиотеки без подписи Microsoft. Под ограничение также попадают обычные сторонние библиотеки без такой подписи.

## Компоненты проекта

| Компонент | Назначение |
|---|---|
| `TargetProcess` | Консольный счётчик из исходного проекта. |
| `DLLLoader` | Загружает `VirusDLL.dll` в собственный процесс. Используется для контрольного запуска без защиты. |
| `VirusDLL` | Демонстрационная библиотека, которая показывает окно `BOOM!` при загрузке. |
| `DLLInjectorAsProcess` и `DllInjectorAsDll` | Компоненты исходного проекта для демонстрации внешнего внедрения DLL. |

| `ProtectedProcess` | Запускает свою копию с ограничением на загрузку DLL и проверяет результат прямой загрузки. |

## Сборка и запуск TargetProcess

При запуске `TargetProcess` каждую секунду выводит значение счётчика, начиная с `Processing - 0`. Политика загрузки DLL проверяется в `ProtectedProcess`.

### Требования

- Windows
- Компилятор MSVC x64 и Windows SDK из комплекта Visual Studio Build Tools

### Сборка

Команды выполняются из корня репозитория в терминале с настроенным окружением MSVC x64.

```cmd
cd DLLInjectionLinkedIn\TargetProcess
cl /nologo /EHsc /FeTargetProcess.exe Source.cpp
```

Исполняемый файл `TargetProcess.exe` создаётся в папке `DLLInjectionLinkedIn\TargetProcess`.

### Запуск

```cmd
.\TargetProcess.exe
```

Приложение работает до остановки через `Ctrl+C`. 

### Запуск приложения:

![TargetProcess](./assets/TargetProcess.png)

## Прямая загрузка DLL без защиты

`DLLLoader.exe` загружает `VirusDLL.dll` в собственный процесс. При загрузке DLL показывает окно `BOOM!` с заголовком `DLLLoader.exe`. Окно подтверждает, что код библиотеки выполнился внутри загрузчика.

![Запуск DLLLoader.exe без защиты](./assets/DLLLoader.png)

Пока окно `BOOM!` открыто, загруженную DLL можно найти в списке модулей `DLLLoader.exe`. На скриншоте PowerShell показывает имя и путь к `VirusDLL.dll`.

![DLL в списке модулей DLLLoader.exe](./assets/DLLLoaderModules.png)

## UpdateProcThreadAttribute

Для настройки защиты при запуске процесса программа получает путь к собственному исполняемому файлу и создаёт его дочернюю копию. Аргумент `STOP_ARG` помечает второй запуск.

Первый вызов `InitializeProcThreadAttributeList` определяет размер списка атрибутов. После выделения памяти второй вызов инициализирует список. Когда `CreateProcessA` завершает работу, память освобождается.

Функция `CreateProcessWithBlockDllPolicy` добавляет в список атрибут `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` через `UpdateProcThreadAttribute`. Атрибут задаёт политику `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON`. Список передаётся в `CreateProcessA` через `STARTUPINFOEXA`.

### Сборка и запуск ProtectedProcess

Сборка и запуск выполняются из корня репозитория в терминале с окружением MSVC x64.

```cmd
cd DLLInjectionLinkedIn\ProtectedProcess
cl /nologo /EHsc /MT /FeProtectedProcess.exe Source.cpp
.\ProtectedProcess.exe
```

### Проверка

Дочерний процесс читает параметры политики через `GetProcessMitigationPolicy`. Значение `MicrosoftSignedOnly = 1` подтверждает, что ограничение на загрузку DLL по подписи Microsoft включено.

Затем дочерний процесс пытается напрямую загрузить тот же файл `DLLLoader\VirusDLL.dll`, который использовался при запуске без защиты.

В выводе видны PID дочернего процесса, состояние политики и результат загрузки DLL.

```text
[i] Process Created With Pid <PID>
[+] Process Is Now Protected With The Block Dll Policy
MicrosoftSignedOnly = 1
VirusDLL.dll blocked. GetLastError = 577 (ERROR_INVALID_IMAGE_HASH)
```

Тестовая DLL не имеет цифровой подписи. Без политики она загрузилась и показала окно `BOOM!`. С включённой политикой Windows отклонила загрузку той же DLL с кодом `577` (`ERROR_INVALID_IMAGE_HASH`).

**Окно Windows при блокировке загрузки.** В режиме `--inspect` Windows показала окно `ProtectedProcess.exe - Bad Image` с кодом `0xC0000428` (`STATUS_INVALID_IMAGE_HASH`). После нажатия **OK** загрузчик вывел код Win32 `577`.

![Отказ Windows при загрузке неподписанной DLL](./assets/ProtectedProcessBadImageSecondRun.png)

### Проверка списка модулей

Запуск с ключом `--inspect` оставляет защищённый процесс открытым после попытки загрузки DLL. PID для проверки выводится в консоли. Процесс завершится после нажатия Enter.

```cmd
.\ProtectedProcess.exe --inspect
```

Список модулей проверяется во втором терминале PowerShell. Вместо `1234` указывается PID, выведенный защищённым процессом.

```powershell
Get-Process -Name DLLLoader -Module |
    Where-Object ModuleName -eq 'VirusDLL.dll' |
    Select-Object ModuleName, FileName

Get-Process -Id 1234 | Select-Object ProcessName, Id
(Get-Process -Id 1234).Modules.ModuleName -contains 'VirusDLL.dll'
```

На скриншоте PID в выводе программы совпадает с PID в проверке PowerShell. Значение `False` показывает, что `VirusDLL.dll` отсутствует в списке модулей этого процесса.

![Код 577 и проверка списка модулей по PID](./assets/ProtectedProcessModules.png)

## Вывод

При прямой загрузке без защиты код `VirusDLL.dll` выполнился внутри `DLLLoader.exe`, а библиотека появилась в списке модулей. Политика, заданная при запуске `ProtectedProcess.exe` через `UpdateProcThreadAttribute`, заблокировала загрузку той же DLL. Результат подтверждён флагом `MicrosoftSignedOnly = 1`, кодом ошибки Windows и отсутствием библиотеки в списке модулей защищённого процесса.
