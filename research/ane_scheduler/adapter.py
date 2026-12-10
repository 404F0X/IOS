"""Accepted R77 Frame/Bus ABI, with target scheduler blocks added."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from handler_adapter import run
