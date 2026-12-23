"""Calls the function under test: python call.py MODULE FUNCTION URL TIMES."""

import asyncio
import importlib
import inspect
import json
import os
import sys


def log(event):
    with open(os.environ["REBINDPROOF_LOG"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


async def settle(awaitable):
    return await awaitable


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
