"""Calls the function under test: python call.py MODULE FUNCTION URL TIMES."""

import asyncio
import importlib
import inspect
import json
import os
import sys
import threading
import time


def log(event):
    with open(os.environ["REBINDPROOF_LOG"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


async def settle(awaitable):
    return await awaitable


def busy(loop, end):
    """Tasks, callbacks that are ready, and timers that fire before the end. asyncio has no public list."""
    timers = [t for t in loop._scheduled if not t.cancelled() and t.when() <= end]
    return asyncio.all_tasks(loop) or loop._ready or timers


def drain(loop, seconds=1.0):
    """Give work that the function left behind a moment. A late retry must not be cut off unseen."""
    end = time.monotonic() + seconds
    while loop and busy(loop, end) and time.monotonic() < end:
        loop.run_until_complete(asyncio.sleep(0.02))
    while any(t.daemon for t in threading.enumerate()) and time.monotonic() < end:
        time.sleep(0.02)


if __name__ == "__main__":
    module, function, url, times = sys.argv[1:]
    sys.path[0] = os.getcwd()  # was the folder of this file
    target = getattr(importlib.import_module(module), function, None)
    if not callable(target):
        log({"e": "fatal", "message": f"{function} is not a function in module {module}"})
        sys.exit(1)
    loop = None  # one loop for all calls, so that a shared async client keeps working
    for call in range(1, int(times) + 1):
        try:
            result = target(url)
            if inspect.isawaitable(result):
                loop = loop or asyncio.new_event_loop()
                loop.run_until_complete(settle(result))
            log({"e": "result", "call": call, "error": None})
        except Exception as error:
            log({"e": "result", "call": call, "error": f"{type(error).__name__}: {error}"})
    drain(loop)
