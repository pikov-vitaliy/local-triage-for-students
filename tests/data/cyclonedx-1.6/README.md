# Схема CycloneDX 1.6 – закреплённая копия

Нужна только тестам выгрузки VEX (`tests/test_vex.py`, `tests/test_vex_export.py`): по ней проверяется документ, который
отдаёт приложение. В пакет npm и образ не входит.

- Источник: [CycloneDX/specification](https://github.com/CycloneDX/specification/tree/master/schema), ревизия
  `4b3f59453366e27c8073fd24e98bf21ef8892c8e`. Копия взята из пакета `cyclonedx-python-lib` 11.7.0, каталог
  `cyclonedx/schema/_res`: в нём ссылки между схемами указывают на соседние файлы.
- Лицензия: Apache License 2.0, полный текст – `LICENSE`, уведомление пакета – `NOTICE`. Лицензия самих схем названа в
  поле `$comment` файлов `bom-1.6` и `jsf-0.82`.
- Файлы не правятся. Их SHA-256 сверяет тест: другая редакция схемы – это осознанная замена, а не случайная правка.
