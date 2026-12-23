"""Замер скорости, устойчивый к чужой нагрузке (бэклог 150). Собственное время вызова нагрузка только увеличивает, поэтому с
пределом сравнивается лучший из пяти замеров, разнесённых по времени: занятость компьютера на несколько секунд проверку не
роняет, а вызов, который медленный сам, превышает предел во всех замерах, сколько бы их ни было. Проверки с пределом по времени помечаются `timing`:
scripts/run_tests.py выполняет их после остальных, по одной, без параллельных частей. Предел – настенное время: если компьютер занят
всё время проверки, она всё равно может упасть."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")
PAUSES = (0.5, 1, 2, 4)  # секунды между замерами: короткие вызовы подряд попали бы в одну и ту же занятость


def within(limit: float, call: Callable[[], T], *, clock: Callable[[], float] = time.perf_counter,
           sleep: Callable[[float], None] = time.sleep) -> T:
    """Итог вызова, уложившегося в limit секунд. Вызов повторяется до пяти раз, поэтому он ничего не должен менять. Замер в
    пределах limit решает дело сразу: лучший из всех замеров уже не хуже."""
    spent = []
    for pause in (0, *PAUSES):
        if pause:
            sleep(pause)
        started = clock()
        result = call()
        spent.append(clock() - started)
        if spent[-1] < limit:
            return result
    raise AssertionError(f"лучший из {len(spent)} замеров – {min(spent):.3f} с при пределе {limit} с")


def first_within(limit: float, call: Callable[[], T], *, clock: Callable[[], float] = time.perf_counter) -> T:
    """Итог вызова, уложившегося в limit секунд с первого раза. Для вызова, который при повторе делает меньше работы (первое
    открытие страницы дописывает базу или заполняет кэш): within() засчитал бы повтор за первый."""
    started = clock()
    result = call()
    spent = clock() - started
    if spent >= limit:
        raise AssertionError(f"первый вызов – {spent:.3f} с при пределе {limit} с")
    return result
