"""Связь с внешним провайдером моделей: проверка по шагам и итог последнего настоящего запроса (план dev42, развилка 6).

Проверка (check_link) – один проход существующего клиента: GET /models сохранённым профилем, без генерации. Клиент сам
отмечает начатые шаги (llm_http.ServerClient.on_step): имя, соединение, TLS, запрос списка моделей. Правила адресов,
ключ, допуск и повторы – те же, что у разбора; второго пути отправки нет. Шаг, до которого дело не дошло, – «не
выполнялся», а не «прошёл».

Последний запрос (recorded_request) – итог обращения разбора или вопроса к модели, хранится по номеру профиля отдельно от
находки: отказ 402 оставляет находку в очереди, и по прогону его потом не восстановить.

В настройки пишутся только коды исходов, статус HTTP и время: ни ключа, ни ответа сервера, ни текста ошибки. Фразы
собираются при показе, на языке интерфейса.
"""

from __future__ import annotations

import contextlib
import logging
import time
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from app import i18n
from app.executors import EXTERNAL_MARK_NOTE
from app.llm import LlmError, PromptOverflowError, ResolveError, SendNotAllowed, model_answered, outcome_unknown
from app.llm_http import ProfileBusy
from app.llm_messages import MODELS_UNAVAILABLE
from app.llm_net import HOST_UNKNOWN_NOTE, NotPublicAddress
from app.logsafe import log_failure
from app.provider_keys import KEY_NOTE_MISSING, KEY_NOTE_OTHER

log = logging.getLogger("local_triage.link")

LAST_REQUEST_KEY = "provider_last_request"  # настройка: {номер профиля: {"at", "work", "outcome", "status"}}

STEPS = ("name", "connect", "tls", "models")
STEP_LABELS = i18n.Labels({"name": "Имя сервера (DNS)", "connect": "Соединение", "tls": "Защищённый канал (TLS)",
                           "models": "Список моделей (запрос с ключом)",
                           "models_no_key": "Список моделей (запрос без ключа)"})
STATE_LABELS = i18n.Labels({"passed": "прошёл", "failed": "не прошёл", "skipped": "не выполнялся"})

LIST_RECEIVED = ("ok", "empty", "model_missing", "unconfirmed")  # список моделей получен (unconfirmed – не весь)
LINKED = (*LIST_RECEIVED, "no_list")  # связь есть; полностью чистый итог – только ok
NOT_SENT = ("not_sent", "host_unknown", "busy")  # отказ приложения до сети: ни один шаг не выполнялся
SUMMARIES = {
    "ok": i18n.N_("Связь есть: провайдер отдал список моделей ({n}), модель «{model}» в нём есть. Отвечает ли модель, "
                  "покажет «Пробный ответ»."),
    "model_missing": i18n.N_("Связь есть, но модели «{model}» нет в списке провайдера ({n}). Нажмите «Проверить», "
                             "выберите модель из списка и сохраните профиль."),
    "unconfirmed": i18n.N_("Связь есть, но модель «{model}» не подтверждена: провайдер отдал не весь список моделей "
                           "(получено {n}), и в полученной части её нет. Есть ли она, покажет «Пробный ответ»."),
    "no_model": i18n.N_("Связь есть: провайдер отдал список моделей ({n}). Модель в профиле не выбрана – выберите её и "
                        "сохраните профиль."),
    "empty": i18n.N_("Связь есть, но список моделей провайдера пуст, и модель не подтверждена. Есть ли она, покажет "
                     "«Пробный ответ»."),
    "no_list": i18n.N_("Сервер доступен, но список моделей не отдаёт: ни модель, ни ключ этим не подтверждены. Их "
                       "проверит «Пробный ответ»."),
    "name": i18n.N_("Обрыв на имени: адрес сервера «{host}» не определился через DNS. Проверьте интернет и VPN; если они "
                    "работают – адрес в профиле."),
    "private": i18n.N_("Обрыв на имени: «{host}» ведёт не в интернет, а во внутреннюю сеть или на этот компьютер. "
                       "Проверьте адрес в профиле и VPN: он мог подменить ответ DNS."),
    "connect": i18n.N_("Обрыв на соединении: имя найдено, но {host}, порт {port}, не отвечает. Проверьте интернет, VPN и "
                       "сетевой экран. Прокси-сервер системы и браузера приложение не использует."),
    "tls": i18n.N_("Обрыв на защищённом канале: сервер {host} принял соединение, но TLS не установлен или сертификат не "
                   "прошёл проверку. Проверьте VPN, антивирус с проверкой HTTPS и дату на компьютере."),
    "no_answer": i18n.N_("Соединение с {host} есть, но ответа на запрос списка моделей нет. Повторите через минуту; если "
                         "не поможет – проверьте VPN или сеть."),
    "wrong_server": i18n.N_("Сервер {host} ответил, но не списком моделей: похоже, это не тот сервер. Проверьте адрес и "
                            "протокол в профиле."),
    "key": i18n.N_("Связь есть, но провайдер не принял ключ (HTTP {status}). Проверьте ключ в профиле и его права в "
                   "личном кабинете провайдера."),
    "no_key": i18n.N_("Связь есть, но провайдер отказал в доступе (HTTP {status}), а запрос шёл без ключа. Отметьте в "
                      "профиле «Сервер требует ключ» и введите ключ."),
    "balance": i18n.N_("Связь есть, но на счёте провайдера нет средств (HTTP {status}). Пополните баланс в личном "
                       "кабинете."),
    "address": i18n.N_("Сервер {host} ответил, но списка моделей по адресу профиля нет (HTTP {status}). Проверьте адрес "
                       "API в профиле."),
    "limit": i18n.N_("Связь есть, но превышен предел запросов провайдера (HTTP {status}). Подождите минуту и "
                     "повторите."),
    "provider": i18n.N_("Связь есть, сбой на стороне провайдера (HTTP {status}). Повторите позже."),
    "refused": i18n.N_("Сервер {host} отклонил запрос списка моделей (HTTP {status}). Проверьте адрес и протокол в "
                       "профиле."),
    "not_sent": i18n.N_("Запрос не отправлен, связь не проверена. Проверьте, что профиль включён, а ключ сохранён для "
                        "этого адреса."),
    "host_unknown": i18n.N_("Запрос не отправлен, связь не проверена: сборщик метрик не передал адреса этого компьютера. "
                            "Запустите его в PowerShell из папки приложения: .\\scripts\\host-metrics.ps1 -Action Start – и "
                            "повторите проверку."),
    "busy": i18n.N_("Запрос не отправлен, связь не проверена: профиль в это время правили. Повторите проверку."),
}

WORK_LABELS = i18n.Labels({"triage": "разбор находки", "ask": "вопрос к модели"})
REQUEST_TEXTS = {
    "ok": i18n.N_("ответ получен"),
    "rejected": i18n.N_("ответ получен, но не принят: не тот формат, обрыв по длине или отказ модели"),
    "stopped": i18n.N_("ответ не принят, повторный запрос не отправлен"),
    "unknown": i18n.N_("результат неизвестен: запрос мог быть принят и оплачен"),
    "key": i18n.N_("провайдер не принял ключ или требует его (HTTP {status})"),
    "balance": i18n.N_("на счёте провайдера нет средств (HTTP {status})"),
    "address": i18n.N_("адрес или модель не найдены (HTTP {status})"),
    "limit": i18n.N_("превышен предел запросов провайдера (HTTP {status})"),
    "provider": i18n.N_("сбой на стороне провайдера (HTTP {status})"),
    "refused": i18n.N_("провайдер отклонил запрос (HTTP {status})"),
}
# Последний запрос обращения не ушёл – почему. Статус в записи – последний ответ того же обращения (429, ответ не по
# формату): тогда не ушёл повтор, и показано и то и другое. Статуса нет – не ушло ничего.
UNSENT_TEXTS = {
    "name": i18n.N_("имя сервера не определилось через DNS"),
    "private": i18n.N_("имя сервера ведёт не в интернет, а во внутреннюю сеть или на этот компьютер"),
    "no_link": i18n.N_("соединения с сервером нет"),
    "busy": i18n.N_("профиль в это время правили"),
    "off": i18n.N_("профиль выключен или внешние провайдеры выключены на этой установке"),
    "mark": i18n.N_("отметка проекта «код не секретный» не действует"),
    "key_missing": i18n.N_("ключ профиля не задан"),
    "key_other": i18n.N_("ключ профиля задан для другого адреса сервера"),
    "host_unknown": i18n.N_("сборщик метрик не передал адреса этого компьютера"),
    "window": i18n.N_("вместе с ответом он не помещается в окно модели из профиля"),
    "deadline": i18n.N_("истёк срок одного обращения"),
}
# отказ допуска узнаётся по совету оператору (SendNotAllowed.note); без совета – выключен профиль или вся установка
NOT_ALLOWED = {HOST_UNKNOWN_NOTE: "host_unknown", EXTERNAL_MARK_NOTE: "mark", KEY_NOTE_MISSING: "key_missing",
               KEY_NOTE_OTHER: "key_other"}


def status_outcome(status: int) -> str:
    """Исход по статусу HTTP. Перенаправление – не тот адрес: клиент их не выполняет."""
    if status in (401, 403):
        return "key"
    if status == 402:
        return "balance"
    if status == 429:
        return "limit"
    if status >= 500:
        return "provider"
    if 300 <= status < 400 or status in (404, 405, 410):
        return "address"
    return "refused"


# ------------------------------------------------------------------------------------------ проверка по шагам

class LinkTrace:
    """Отметки клиента о начатых шагах: (имя шага, время)."""

    def __init__(self, clock: Callable[[], float] = time.perf_counter) -> None:
        self.clock = clock
        self.marks: list[tuple[str, float]] = []

    def __call__(self, name: str) -> None:
        self.marks.append((name, self.clock()))

    @property
    def reached(self) -> str:
        return self.marks[-1][0] if self.marks else ""

    def steps(self, outcome: str) -> list[dict[str, Any]]:
        """Шаги с состоянием и временем в миллисекундах. Шаг прошёл, только если после него клиент пошёл дальше; список
        моделей – только если он получен. Запрос, которого допуск не пустил в сеть, шагов не выполнял."""
        end = self.clock()
        first = {name: i for i, (name, _at) in reversed(list(enumerate(self.marks)))}
        result = []
        for name in STEPS:
            index = first.get(name)
            if index is None or outcome in NOT_SENT:
                result.append({"step": name, "state": "skipped", "ms": None})
                continue
            later = index + 1 < len(self.marks)
            until = self.marks[index + 1][1] if later and name != "models" else end
            passed = outcome in LIST_RECEIVED if name == "models" else later
            result.append({"step": name, "state": "passed" if passed else "failed",
                           "ms": max(0, round((until - self.marks[index][1]) * 1000))})
        return result


def link_outcome(error: LlmError | None, reached: str, names: list[str], model: str, messages_api: bool,
                 no_list: bool, rejected: int = 0, more: bool = False) -> str:
    """Код исхода проверки. no_list – клиент Messages API подставил имя из профиля вместо списка; rejected – сколько
    записей ответа отброшено: в списке без единой записи модели моделей нет не потому, что он пуст; more – список получен
    не целиком: модели, которой в нём нет, это не отрицает."""
    if no_list or (messages_api and error is not None and error.status in MODELS_UNAVAILABLE):
        return "no_list"
    if error is None:
        if not names:
            return "wrong_server" if rejected else "unconfirmed" if more and model else "empty"
        if not model or model in names:
            return "ok"
        return "unconfirmed" if more else "model_missing"
    if isinstance(error, SendNotAllowed):  # нет адресов компьютера от сборщика – профиль и ключ ни при чём
        return "host_unknown" if error.note == HOST_UNKNOWN_NOTE else "not_sent"
    if isinstance(error, ProfileBusy):
        return "busy"
    if isinstance(error, NotPublicAddress):
        return "private"
    if error.status is not None:
        return status_outcome(int(error.status))
    return {"name": "name", "connect": "connect", "tls": "tls", "models": "no_answer",
            "answer": "wrong_server"}.get(reached, "not_sent")


def check_link(client: Any, kind: str, model: str) -> dict[str, Any]:
    """Один проход клиента по /models -> {"outcome", "status", "models": сколько, "more": список не целиком, "steps"}. Запрос
    один; второй – только у Messages API, когда модели профиля нет на первой странице списка."""
    trace = LinkTrace()
    if kind == "messages":
        client.fallback_model, client.full_list = model, False
    client.on_step = trace
    error: LlmError | None = None
    names: list[str] = []
    try:
        names = [str(m["name"]) for m in client.list_models() if m.get("source") != "unlisted"]
    except LlmError as e:
        error = e
    finally:
        client.on_step = None
    more = bool(getattr(client, "models_more", False))
    outcome = link_outcome(error, trace.reached, names, model, kind == "messages",
                           bool(getattr(client, "models_unavailable", False)), int(getattr(client, "models_rejected", 0)), more)
    return {"outcome": outcome, "status": error.status if error is not None else None,
            "models": len(names) if outcome in LIST_RECEIVED else 0, "more": more, "steps": trace.steps(outcome)}


def step_time(ms: Any) -> str:
    """Время шага: до секунды – в миллисекундах, дальше – в секундах."""
    if not isinstance(ms, (int, float)):
        return ""
    if ms < 1000:
        return i18n._("{n} мс", n=round(ms))
    text = f"{ms / 1000:.1f}"
    return i18n._("{seconds} с", seconds=text.replace(".", ",") if i18n.current() == "ru" else text)


def link_view(profile: Mapping[str, Any], entry: Mapping[str, Any]) -> dict[str, Any]:
    """Сохранённый итог проверки – для показа: {"tone", "summary", "steps", "at"}."""
    parts = urllib.parse.urlsplit(str(profile.get("base_url") or ""))
    outcome = str(entry.get("outcome") or "")
    model = str(profile.get("default_model") or "")
    keyed = str(profile.get("auth") or "none") == "bearer"  # после правки профиля итог устаревает: способ входа – тот же
    text = SUMMARIES["no_model" if outcome == "ok" and not model else
                     "no_key" if outcome == "key" and not keyed else outcome]
    count: int | str = int(entry.get("models") or 0)
    if entry.get("more") and outcome == "ok":
        count = i18n._("не меньше {n}", n=count)
    return {"tone": "ok" if outcome == "ok" else "warn" if outcome in LINKED else "err",
            "summary": i18n._(text, host=parts.hostname or "", port=parts.port or 443, status=entry.get("status") or "",
                              n=count, model=model),
            "steps": [{"label": STEP_LABELS["models_no_key" if s["step"] == "models" and not keyed else s["step"]],
                       "state": s["state"], "word": STATE_LABELS[s["state"]],
                       "time": step_time(s.get("ms"))} for s in entry.get("steps") or []],
            "at": str(entry.get("at") or "")}


# ------------------------------------------------------------------------------------------ последний запрос

def request_outcome(error: LlmError | None) -> str:
    """Код итога обращения к модели; "" – ни один запрос обращения провайдеру не ушёл по решению приложения (профиль
    выключен, отметка снята, промпт не помещается в окно, профиль правят): это не запрос, запоминать нечего."""
    if error is None:
        return "ok"
    if isinstance(error, (SendNotAllowed, PromptOverflowError, ProfileBusy)):
        if not error.sent:
            return ""
        if isinstance(error, SendNotAllowed):
            return NOT_ALLOWED.get(error.note, "off")
        return "busy" if isinstance(error, ProfileBusy) else "window"
    if isinstance(error, ResolveError):
        return "name"
    if outcome_unknown(error):
        return "unknown"
    if isinstance(error, NotPublicAddress):
        return "private"
    if error.status is not None:
        return status_outcome(int(error.status))
    if model_answered(error):
        return "rejected"
    if error.reason:  # клиент сам прекратил обращение до отправки: срок вышел или исчерпан предел отправок
        return "deadline" if error.reason == "deadline" else "stopped"
    return "no_link"


@contextlib.contextmanager
def recorded_request(db: Any, execution: Mapping[str, Any] | None, work: str, after_drop: bool = False) -> Iterator[None]:
    """Обращение разбора (work = triage) или вопроса (ask) к внешнему провайдеру: чем закончилось – в настройку по номеру
    профиля. Запись держится до следующего обращения. Сбой записи обращение не роняет – он виден в журнале.
    after_drop – повтор после обрыва без ответа: если он не ушёл, последний настоящий запрос – оборвавшийся, запись о нём
    («мог быть принят и оплачен») остаётся."""
    try:
        yield
    except LlmError as e:
        if not (after_drop and e.answered is None and request_outcome(e) in UNSENT_TEXTS):
            _record(db, execution, work, e)
        raise
    _record(db, execution, work, None)


def _record(db: Any, execution: Mapping[str, Any] | None, work: str, error: LlmError | None) -> None:
    source = execution or {}
    pid = source.get("provider_id")
    if str(source.get("trust") or "") != "external" or pid is None:
        return
    outcome = request_outcome(error)
    if not outcome:
        return
    status = error.status if error is not None else None
    if outcome in UNSENT_TEXTS and error is not None:
        status = error.answered  # этот запрос не ушёл: что сервер ответил на предыдущий запрос обращения, если он был
    try:
        from app.db import now_iso
        db.update_json_entry(LAST_REQUEST_KEY, str(int(pid)),
                             {"at": now_iso(), "work": work, "outcome": outcome, "status": status})
    except Exception as e:  # ответ модели важнее этой записи; сбой виден в журнале приложения
        log_failure(log, "итог последнего запроса к провайдеру не записан (профиль %s)", e, pid)


def _request_text(outcome: str, status: Any) -> str:
    """Чем закончился последний запрос – на языке интерфейса."""
    if outcome in REQUEST_TEXTS:
        return i18n._(REQUEST_TEXTS[outcome], status=status or "")
    reason = i18n._(UNSENT_TEXTS[outcome])
    if not status:
        return i18n._("запрос не ушёл: {reason}", reason=reason)
    # повтор после принятого ответа клиент делает только для ответа не по формату
    answer = (i18n._("ответ получен, но не по формату") if 200 <= int(status) < 300 else
              i18n._(REQUEST_TEXTS[status_outcome(int(status))], status=status))
    return i18n._("{answer}; повторный запрос не отправлен: {reason}", answer=answer, reason=reason)


def last_request_view(db: Any, provider_id: int) -> dict[str, Any] | None:
    """Последний запрос разбора или вопроса по профилю: {"text", "at", "ok"}; запросов не было – None."""
    saved = db.get_settings().get(LAST_REQUEST_KEY)
    entry = saved.get(str(int(provider_id))) if isinstance(saved, dict) else None
    if not isinstance(entry, dict) or entry.get("outcome") not in (*REQUEST_TEXTS, *UNSENT_TEXTS):
        return None
    return {"text": i18n._("Последний запрос к провайдеру ({work}): {result}", work=WORK_LABELS.get(entry.get("work"), ""),
                           result=_request_text(entry["outcome"], entry.get("status"))),
            "at": str(entry.get("at") or ""), "ok": entry["outcome"] == "ok"}
