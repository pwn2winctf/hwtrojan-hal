"""Import a classroom stage outside HAL's injected script globals."""

import importlib.util
import os
from pathlib import Path

stage = Path(os.environ["HAL_STAGE"]).resolve()
spec = importlib.util.spec_from_file_location("classroom_stage", stage)
if spec is None or spec.loader is None:
    raise RuntimeError(f"não foi possível importar {stage}")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
