"""Выгрузка решений SCA проекта в CycloneDX VEX (ADR-0161): страница со счётом и сам файл. Только чтение: решения,
отметки «Проверено» и статусы Hub не меняются, в сеть ничего не уходит."""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from app import __version__, defect, i18n, sca, sca_text, vex
from app.db import Database, ScaSnapshot, now_iso
from app.feeds import FeedStore
from app.models import Finding
from app.routes.common import db_of, project_or_404, render
from app.routes.feeds import store_of
from app.routes.sca import comment_origin, decision_state, sca_defect

router = APIRouter()


def _aliases(snap: ScaSnapshot, finding: Finding, row: dict, review: dict) -> dict[str, dict]:
    """Соответствия номеров находки для файла: поставщика – при любом регистре номера, ответа агента – только при
    действующем согласии с ним (`decision_state`). У находки, пропавшей из выгрузки, согласие тоже действует: её номера
    остаются в классах пакета, и связь, которую подтвердил оператор, не теряется."""
    ids = sca.finding_ids(finding)
    state = decision_state(finding, review, snap.latest_answer, {**row, "missing": 0})[0]
    agreed = review.get("decision") == "agree" and state in ("ok", "not_ready")
    return sca.aliases_for(ids, snap.vendor_map(ids), snap.latest_answer if agreed else None)


def _classes(snap: ScaSnapshot, *, as_card: bool = False) -> dict[str, str]:
    """Карта классов уязвимостей пакета: номера всех находок пакета, в том числе пропавших из выгрузки, их соответствия и
    записи исследования. Номер без соответствий входит в карту с пустым списком. Для рекомендации соответствия – те же,
    что у номеров файла (`_aliases`). as_card=True – как у карточки и дефекта (`sca_defect`): точный номер в карте
    поставщика и ответ агента у всякого согласия; так считаются решения о применимости – число сходится с карточкой."""
    mapping: dict[str, list[str]] = {}
    for number in snap.sca_components(snap.project_id, include_missing=True)[0]["finding_ids"]:
        row = snap.get_finding(snap.project_id, number)
        finding = Finding.from_dict(row["data"])
        review = snap.get_review(snap.project_id, finding.hub_id) or {}
        if as_card:
            ids = sca.finding_ids(finding)
            found = sca.aliases_for(ids, snap.ast_map(ids), snap.latest_answer if review.get("decision") == "agree" else None)
        else:
            found = _aliases(snap, finding, row, review)
        for vuln_id, info in found.items():
            mapping.setdefault(vuln_id, []).extend(info.get("aliases") or [])
    return sca_text.union_classes(sca_text.class_groups([], mapping, _payload(snap)))


def _payload(snap: ScaSnapshot) -> dict | None:
    return (snap.research or {}).get("payload") or None


def _verified_target(snap: ScaSnapshot, store: FeedStore, finding: Finding, review: dict, today: str,
                     known: dict[int, str]) -> str:
    """Целевая версия текста дефекта, в наборе которого стоит находка, если её проверка вернула `verified`, иначе "".
    Берётся у самого дефекта, поэтому разойтись с ним не может; known – уже посчитанные наборы пакета."""
    place = snap.placed.get(finding.hub_id)
    if place is not None and place.get("set_no") is None:  # «без дефекта»: набора нет
        return ""
    set_no = 0 if place is None else int(place["set_no"])
    if set_no not in known:
        view = sca_defect(snap.for_finding(finding.hub_id), store, snap.project_id, finding, review, today=today)
        verified = (view.get("check") or {}).get("state") == "verified"
        known[set_no] = str(view.get("target") or "") if verified else ""
    return known[set_no]


def _package_items(snap: ScaSnapshot, store: FeedStore, today: str) -> tuple[list[vex.Item], int]:
    """Находки одного пакета для выгрузки и число действующих решений о применимости его уязвимостей."""
    rep, payload, latest = _classes(snap), _payload(snap), snap.latest_answer
    targets: dict[int, str] = {}
    proven: dict[tuple[str, str], bool] = {}  # (цель, номер): у пакета ответ один на все находки
    items = []
    for row in snap.current_members:
        finding = Finding.from_dict(row["data"])
        review = snap.get_review(snap.project_id, finding.hub_id) or {}
        decision = str(review.get("decision") or "")
        status, outcome = decision_state(finding, review, latest, row)
        state, concluded = vex.state_of(status, outcome, decision, str(review.get("kapo_state") or ""))
        public = vex.public_ids(sca.finding_ids(finding), _aliases(snap, finding, row, review))
        detail, draft = "", False
        if concluded:
            comment = str(review.get("final_comment") or "")
            origin = comment_origin(snap, snap.project_id, finding, comment)
            draft = bool(origin) and origin != outcome  # заготовка к другому выводу – не обоснование (ADR-0088)
            if not draft:
                detail = vex.strip_number(defect.edges(comment))
                detail = detail if detail.strip() else ""
        fixes = {}
        if state == vex.EXPLOITABLE and outcome == "true_positive":
            target = _verified_target(snap, store, finding, review, today, targets)
            for i in public if target else ():
                if (target, i) not in proven:
                    proven[target, i] = vex.fix_applies(finding.package_ecosystem, target, i, payload, rep)
                if proven[target, i]:
                    fixes[i] = target
        items.append(vex.Item(
            number=finding.hub_id, ids=tuple(public), state=state, concluded=concluded, detail=detail, targets=fixes,
            draft=draft, path_like=vex.path_like(finding.package_ecosystem, finding.package_name, finding.version),
            component=vex.component_of(finding.package_ecosystem, finding.package_name, finding.version)))
    if not any(not i.skipped for i in items):
        return items, 0
    decided = sca_text.applicability(snap.applicability, _classes(snap, as_card=True),
                                     int((snap.research or {}).get("revision") or 0))
    return items, sum(bool(info["decision"]) for info in decided.values())


def export_of(db: Database, store: FeedStore, project_id: int, today: str) -> tuple[vex.Export, int]:
    """Выгрузка проекта на дату today (YYYY-MM-DD) и число действующих решений о применимости у компонентов файла."""
    items, applicability = [], 0
    for snap in db.sca_package_snapshots(project_id):
        found, decided = _package_items(snap, store, today)
        items += found
        applicability += decided
    return vex.collect(items), applicability


def empty_reason(export: vex.Export) -> str:
    """Почему файла нет, "" – файл есть."""
    if export.represented:
        return ""
    if not export.findings:
        return i18n._("В текущей выгрузке нет находок SCA.")
    return i18n._("Ни одна находка SCA не попадает в файл: у каждой нет имени или версии компонента либо публичного "
                  "идентификатора уязвимости.")


@router.get("/projects/{project_id}/sca/vex", response_class=HTMLResponse)
def vex_page(request: Request, project_id: int):
    project = project_or_404(request, project_id)
    db = db_of(request)
    export, applicability = export_of(db, store_of(request), project_id, now_iso()[:10])
    return render(request, "sca/vex.html", {
        "project": project, "counts": db.count_findings(project_id), "stats": db.review_stats(project_id),
        "export": export, "applicability": applicability, "empty_reason": empty_reason(export)})


@router.get("/projects/{project_id}/sca/vex.json")
def vex_file(request: Request, project_id: int):
    project_or_404(request, project_id)
    now = now_iso()
    export, _ = export_of(db_of(request), store_of(request), project_id, now[:10])
    if reason := empty_reason(export):
        raise HTTPException(status_code=409, detail=reason)
    body = json.dumps(vex.document(export, serial=str(uuid.uuid4()), timestamp=now, app_version=__version__),
                      ensure_ascii=False, indent=2)
    return Response(body.encode("utf-8"), media_type=vex.MEDIA_TYPE, headers={
        "Content-Disposition": f'attachment; filename="vex-{now[:10]}.cdx.json"', "Cache-Control": "no-store"})
