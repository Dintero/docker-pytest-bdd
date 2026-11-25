"""pytest plugin: keep pytest-parallel working on Python 3.14+.

Python 3.14 changed the default multiprocessing start method on Linux from
``fork`` to ``forkserver``. pytest-parallel 0.1.1 passes the pytest session
(which holds module objects) to its worker processes, which only works with
``fork``; with ``forkserver`` it crashes with
``TypeError: cannot pickle 'module' object``.

Registered via the ``pytest11`` entry point, so it is active for every
pytest run in the image without changes to consumer projects. It only acts
when pytest-parallel will run (``--workers`` or ``--tests-per-worker``,
from the command line or ini file); either option makes it spawn worker
processes.
"""

import multiprocessing

import pytest


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    try:
        from pytest_parallel import parse_config
    except ImportError:  # pytest-parallel not installed
        return
    active = parse_config(config, "workers") or parse_config(config, "tests_per_worker")
    if active and multiprocessing.get_start_method(allow_none=True) != "fork":
        multiprocessing.set_start_method("fork", force=True)
