# SOC Home Lab

Учебный проект для начинающего SOC-аналитика: анализ логов аутентификации, корреляция событий, верификация алертов и документирование расследования.

## Architecture

```mermaid
flowchart LR
 A[Linux / Windows logs] --> B[Normalized JSONL]
 B --> C[Python offline analyzer]
 B --> D[Wazuh collector]
 D --> E[Manager / Indexer / Dashboard]
 C --> F[JSON report]
 E --> G[Analyst triage]
 F --> G
```

Linux/Windows в схеме — целевые источники. В демо используются синтетические нормализованные события, не реальные журналы ОС.

## Quick start (Python 3.11+)

Из корня проекта:

```bash
python -m unittest discover -s tests -v
python analyzer.py samples/auth.jsonl --output report.json
```

Зависимости отсутствуют. На Windows можно заменить `python` на `py`. Ожидается 7 событий, 0 ошибок разбора, 2 алерта. Параметры `--threshold` и `--window` задают порог и окно в секундах. События сортируются по времени; граница окна включена. Корреляция по хосту и IP; успешный вход после серии ошибок повышает приоритет, но не доказывает компрометацию. Отчет содержит диагностические ошибки по строкам.

## Wazuh lab (optional)

1. Разверните официальный single-node Docker stack в изолированной локальной VM по [документации](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html). Используйте поддерживаемый релиз, смените стандартные пароли и не публикуйте порты в Интернет.
2. На менеджере добавьте `wazuh/lab_rules.xml` в `/var/ossec/etc/rules/` (проверьте отсутствие конфликтов ID). Для Docker используйте постоянный том или конфигурацию согласно документации.
3. Проверьте конфигурацию и запустите `/var/ossec/bin/wazuh-logtest` внутри менеджера. Вставьте строки из `samples/auth.jsonl` в одной сессии. Проверьте ID 110100, 110101 и 110102. Корреляция Wazuh использует время обработки событий, а Python — timestamps из файла; результаты не обязаны совпадать при повторной загрузке.
4. Для проверки сбора создайте файл `/var/log/soc-home-lab/auth.jsonl` на выбранном Linux-агенте или менеджере. Добавьте блок из `wazuh/localfile.xml` внутрь существующего `ossec_config`, не заменяя весь конфиг. Перезапустите соответствующий сервис после проверки конфигурации, затем добавьте строки из образца в файл. Для Docker обеспечьте доступ к файлу через том. В Dashboard проверьте фильтр по ID правил и диапазону времени.
5. Для реальных источников отдельно настройте Linux journald/auth logs и Windows Security Event Channel по официальной документации. События 4624/4625 и SSH-события требуют отдельной нормализации или штатных правил Wazuh; текущие правила предназначены только для синтетического JSON.

## Investigation

See [triage playbook](docs/triage.md). Synthetic evidence only; no attack traffic or active response is generated.

## Validation and limitations

- Offline analyzer: automated unit tests and example report.
- GitHub Actions workflow included; remote run depends on repository setup.
- Wazuh XML provided as a starting configuration; live Wazuh deployment, agent enrollment and Dashboard verification have not been performed. Do not present them as completed experience.
- No real credentials, personal logs or external targets. IPs are documentation ranges.

References: [custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html), [rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html), [log collection](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html).
